#!/usr/bin/env bash
# Standalone, read-only CCE check. Exit 0/pass, 1/fail, 2/manual.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-08"

import re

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

def check():
    output = query("""
        SELECT current_setting('password_encryption'),
               count(*) FILTER (WHERE rolpassword IS NOT NULL
                                AND rolpassword NOT LIKE 'SCRAM-SHA-256$%')
        FROM pg_authid
    """)
    mode, separator, weak = output.partition("|")
    if not separator or mode not in {"scram-sha-256", "md5"} or not weak.isdecimal():
        return "unknown", "비밀번호 저장 알고리즘의 유형별 건수를 읽지 못했습니다."
    evidence = f"저장 기본값 {mode}, SCRAM이 아닌 저장 비밀번호 {weak}개"
    return ("pass" if mode == "scram-sha-256" and int(weak) == 0 else "fail"), evidence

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
                      "status": "pass" if status == "pass" else "fail",
                      "evidence": evidence[:1024]}, ensure_ascii=False))
    return {"pass": 0, "fail": 1, "unknown": 2}[status]


sys.exit(report())
PY
