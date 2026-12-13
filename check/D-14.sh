#!/usr/bin/env bash
# Standalone, read-only CCE check. Exit 0/pass, 1/fail, 2/manual.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-14"

import re
import os

UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")


def query(statement):
    units = command("systemctl", "list-units", "--state=active", "--plain", "--no-legend",
                    "postgresql*.service", "patroni*.service")
    active = {line.split()[0] for line in units.splitlines() if line.split()}
    clusters = {unit for unit in active if unit != "postgresql.service" and UNIT.fullmatch(unit)}
    if len(clusters) > 1 or not (clusters or "postgresql.service" in active):
        raise ValueError("점검할 PostgreSQL 가동 클러스터를 하나로 특정하지 못했습니다.")
    return command("runuser", "-u", "postgres", "--", "env", "-i",
                   "PATH=/usr/bin:/bin", "PGCONNECT_TIMEOUT=2", "PGOPTIONS=-c default_transaction_read_only=on",
                   "psql", "-XwqAt", "-h", "/var/run/postgresql", "-p", "5432",
                   "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", statement).strip()

from pathlib import Path
import pwd
import stat


def check():
    data = json.loads(query("""
        SELECT json_build_object(
            'config', current_setting('config_file'),
            'hba', current_setting('hba_file'),
            'ident', current_setting('ident_file'),
            'included', coalesce((SELECT json_agg(DISTINCT sourcefile)
                                  FROM pg_file_settings WHERE sourcefile IS NOT NULL), '[]'),
            'config_error', EXISTS (SELECT 1 FROM pg_file_settings WHERE error IS NOT NULL),
            'data', current_setting('data_directory'),
            'log_dir', current_setting('log_directory'),
            'collector', current_setting('logging_collector'))
    """))
    try:
        postgres = pwd.getpwnam("postgres")
    except KeyError:
        return "unknown", "postgres 운영체제 계정을 확인하지 못했습니다."
    paths = {Path(path): 0o640 for path in [data["config"], data["hba"], data["ident"], *data["included"]]}
    history = Path(postgres.pw_dir, ".psql_history")
    try:
        history.lstat()
    except FileNotFoundError:
        pass
    else:
        paths[history] = 0o600

    unresolved = data["collector"] != "on" or data["config_error"]
    if data["collector"] == "on":
        log_dir = Path(data["data"]) / data["log_dir"]
        try:
            logs = [path for path in log_dir.iterdir() if path.is_file()]
            unresolved |= not logs
            for path in logs:
                paths.setdefault(path, 0o640)
        except OSError:
            unresolved = True

    verified = 0
    for path, maximum in sorted(paths.items()):
        if not path.is_absolute():
            unresolved = True
            continue
        try:
            info = path.lstat()
        except OSError:
            unresolved = True
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            unresolved = True
            continue
        try:
            xattrs = os.listxattr(path, follow_symlinks=False)
        except OSError:
            unresolved = True
            continue
        if any(name != "security.selinux" for name in xattrs):
            unresolved = True
            continue
        mode = stat.S_IMODE(info.st_mode)
        if info.st_uid not in {0, postgres.pw_uid} or mode & ~maximum:
            return "fail", f"{path} UID {info.st_uid} 권한 {mode:04o}, 허용 권한 {maximum:04o} 이하"
        verified += 1
    if unresolved:
        return "unknown", f"주요 파일 {verified}개 확인. 일부 경로나 외부 로그 파일을 확인해야 합니다."
    return "pass", f"주요 파일 {verified}개에서 허용 소유자와 권한 기준 충족"

def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=4, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 실행 결과를 확인하지 못했습니다.")
    return result.stdout


def report():
    try:
        status, evidence = check()
    except ValueError as exc:
        status, evidence = "unknown", str(exc)
    except (OSError, subprocess.SubprocessError):
        status, evidence = "unknown", "실행 상태나 파일을 읽지 못했습니다."
    print(json.dumps({"schema_version": 1, "code": CODE,
                      "status": status,
                      "evidence": evidence[:1024]}, ensure_ascii=False))
    return {"pass": 0, "fail": 1, "unknown": 2}[status]


sys.exit(report())
PY
