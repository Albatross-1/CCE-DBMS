#!/usr/bin/env bash
# D-07 root 권한으로 서비스 구동 제한
# 실행 중인 PostgreSQL master 프로세스의 실제 UID를 확인합니다.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import os
import re
import subprocess
import sys

CODE = "D-07"
UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")

def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            universal_newlines=True, timeout=8, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 실행 상태를 확인하지 못했습니다.")
    return result.stdout.strip()

def emit(result):
    """화면에는 안내 주석만 제공하고 기존 판정은 그대로 전달한다."""
    result.setdefault("verdict_reason", result["evidence"])
    rows = result.setdefault("observations", [])
    result["fix_snippet"] = None
    if result["status"] in ("fail", "unknown"):
        if not rows:
            result["observations"] = [{
                "target": CODE, "current": "수집 미완료", "expected": None,
                "ok": None, "note": result["evidence"], "decisive": True,
            }]
        if rows:
            lines = ["# 현재 프로세스 정보 " + rows[0]["current"],
                     "# UID 목록에 0이 있습니다. 서비스 실행 사용자와 데이터 경로 소유자를 대조하세요.",
                     "# 전용 계정 적용을 검토한 뒤 D-07에서 모든 UID가 0이 아닌지 재확인하세요."]
        else:
            lines = ["# 서비스 인스턴스와 PID 파일, 프로세스 상태를 조회할 수 있는지 확인하세요.",
                     "# 수집 환경을 복구한 뒤 D-07을 다시 점검하세요."]
        result["fix_snippet"] = {
            "language": "shell", "title": "서비스 실행 계정 검토", "lines": lines,
        }
    print(json.dumps(result, ensure_ascii=False))


def report():
    observations = []
    try:
        units = command("systemctl", "list-units", "--state=active", "--plain", "--no-legend",
                        "postgresql*.service", "patroni*.service")
        active = {line.split()[0] for line in units.splitlines() if line.split()}
        clusters = {unit for unit in active if unit != "postgresql.service" and UNIT.fullmatch(unit)}
        if len(clusters) > 1 or not (clusters or "postgresql.service" in active):
            raise ValueError("가동 PostgreSQL 클러스터를 하나로 특정하지 못했습니다.")
        data_directory = command("runuser", "-u", "postgres", "--", "env", "-i",
                        "PATH=/usr/bin:/bin", "PGCONNECT_TIMEOUT=2",
                        "psql", "-XwqAt", "-h", "/var/run/postgresql", "-p", "5432",
                        "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1",
                        "-c", "SELECT current_setting('data_directory')")
        pid_file = os.path.join(data_directory, "postmaster.pid")
        with open(pid_file, encoding="ascii") as stream:
            pid = int(stream.readline().strip())
        with open(f"/proc/{pid}/status", encoding="ascii") as stream:
            uid_line = next(line for line in stream if line.startswith("Uid:"))
        uids = [int(value) for value in uid_line.split()[1:5]]
        uid = uids[1]
        try:
            import pwd
            username = pwd.getpwuid(uid).pw_name
        except (ImportError, KeyError):
            username = str(uid)
        if 0 in uids:
            status, evidence = "fail", f"PostgreSQL master PID {pid}가 root UID로 실행 중입니다."
            rc = 1
        else:
            status, evidence = "pass", f"PostgreSQL master PID {pid}가 비root 계정 {username} (UID {uid})으로 실행 중입니다."
            rc = 0
        observations = [{"target": "PostgreSQL master process", "current": f"PID {pid}; UID {uid}",
                         "expected": "non-root UID", "ok": 0 not in uids,
                         "note": "실행 중인 master 프로세스의 실제 UID", "decisive": True}]
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError) as exc:
        status, evidence, rc = "unknown", str(exc)[:1024], 2
    reason = evidence
    emit({"schema_version": 1, "code": CODE, "status": status,
                      "reason_code": "manual_review_required" if rc == 2 else None,
                      "evidence": evidence, "verdict_reason": reason,
                      "observations": observations})
    return rc

sys.exit(report())
PY
