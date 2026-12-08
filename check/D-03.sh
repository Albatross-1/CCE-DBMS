#!/usr/bin/env bash
# /check/D-03.sh
# D-03 비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정
#
# 저장 비밀번호가 있는 로그인 역할의 유한 만료일 설정과 경과 여부를 집계한다.
# [양호] 비밀번호 사용 기간과 복잡도 설정이 기관 정책과 일치함
# [수동 확인] 기관의 복잡도 기준과 실제 인증 공급자의 정책을 확인한다.
# [기준] 2026 KISA 상세가이드 603쪽
# [실행] sudo bash check/D-03.sh (읽기 전용)
# [종료 코드] 2=수동 확인 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-03"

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
                   "PATH=/usr/bin:/bin", "PGCONNECT_TIMEOUT=2", "PGOPTIONS=-c default_transaction_read_only=on "
                   "-c statement_timeout=3000 -c search_path=pg_catalog",
                   "psql", "-XwqAt", "-h", "/var/run/postgresql", "-p", "5432",
                   "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", statement).strip()


def collect_evidence():
    fields = query("""
        SELECT count(*),
               count(*) FILTER (WHERE rolvaliduntil IS NULL OR NOT isfinite(rolvaliduntil)),
               count(*) FILTER (WHERE rolvaliduntil <= CURRENT_TIMESTAMP)
        FROM pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL
        """).split("|")
    if len(fields) != 3 or any(re.fullmatch(r"[0-9]{1,20}", field) is None for field in fields):
        raise ValueError("PostgreSQL 점검 결과를 해석하지 못했습니다.")
    return ("저장 비밀번호가 있는 로그인 역할 {0}개, 유한 만료일 미설정 {1}개, 만료일 경과 {2}개. "
            "기관의 유효기간·복잡도 기준과 실제 인증 공급자 설정을 확인하세요.").format(*fields)


def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=4, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 실행 결과를 확인하지 못했습니다.")
    return result.stdout


def report():
    try:
        evidence = collect_evidence()
    except ValueError as exc:
        evidence = str(exc)
    except (OSError, subprocess.SubprocessError):
        evidence = "PostgreSQL 실행 상태나 설정을 읽지 못했습니다."
    print(json.dumps({"schema_version": 1, "code": CODE,
                      "status": "fail",
                      "evidence": evidence[:1024]}, ensure_ascii=False))
    return 2


sys.exit(report())
PY
