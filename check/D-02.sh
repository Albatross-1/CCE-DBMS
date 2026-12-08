#!/usr/bin/env bash
# /check/D-02.sh
# D-02 데이터베이스의 불필요 계정을 제거하거나, 잠금설정 후 사용
#
# 로그인 가능 역할, NOLOGIN 역할 및 비밀번호 유효기간 경과 역할을 집계한다.
# [양호] 퇴직자·미사용·테스트 계정 등 불필요한 계정이 없음
# [수동 확인] 역할의 업무 필요성과 퇴직·미사용 계정 여부는 승인 목록으로 확인한다.
# [기준] 2026 KISA 상세가이드 600쪽
# [실행] sudo bash check/D-02.sh (읽기 전용)
# [종료 코드] 2=수동 확인 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-02"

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
        SELECT count(*) FILTER (WHERE rolcanlogin),
               count(*) FILTER (WHERE NOT rolcanlogin),
               count(*) FILTER (WHERE rolcanlogin AND rolvaliduntil <= CURRENT_TIMESTAMP)
        FROM pg_roles WHERE rolname !~ '^pg_'
        """).split("|")
    if len(fields) != 3 or any(re.fullmatch(r"[0-9]{1,20}", field) is None for field in fields):
        raise ValueError("PostgreSQL 점검 결과를 해석하지 못했습니다.")
    return ("사용자 정의 로그인 역할 {0}개, NOLOGIN 역할 {1}개, 비밀번호 유효기간 경과 로그인 역할 {2}개. "
            "퇴직·미사용·테스트 계정을 승인 목록과 대조하세요.").format(*fields)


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
