#!/usr/bin/env bash
# /check/D-26.sh
# D-26 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정
#
# 접속 기록, SQL 기록, 로그 수집기 및 pgaudit 설정 여부를 읽는다.
# [양호] DB 감사 로그 정책이 수립되어 있고 실제 설정과 기록에 반영됨
# [수동 확인] 기관 기준에 맞는 기록 범위, 실제 로그 생성 및 보존을 확인한다.
# [기준] 2026 KISA 상세가이드 666쪽
# [실행] sudo bash check/D-26.sh (읽기 전용)
# [종료 코드] 2=수동 확인 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-26"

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
        SELECT current_setting('log_connections') <> 'off',
               current_setting('log_disconnections') <> 'off',
               current_setting('log_statement'),
               current_setting('logging_collector') <> 'off',
               current_setting('pgaudit.log', true) IS NOT NULL
    """)
    fields = output.split("|")
    if (len(fields) != 5 or fields[2] not in {"none", "ddl", "mod", "all"}
            or any(fields[index] not in {"t", "f"} for index in (0, 1, 3, 4))):
        return "unknown", "PostgreSQL 감사 기록 설정을 읽지 못했습니다."
    connections, disconnections, statements, collector, pgaudit = fields

    def enabled(value):
        return "켜짐" if value == "t" else "꺼짐"

    evidence = (f"접속 기록 {enabled(connections)}, 접속 종료 기록 {enabled(disconnections)}, "
                f"log_statement={statements}, 로그 수집기 {enabled(collector)}, "
                f"pgaudit.log 설정 {'감지됨' if pgaudit == 't' else '미감지'}. "
                "기관 정책에 따른 기록 범위, 실제 로그 생성 및 보존을 확인하세요.")
    return "unknown", evidence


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
