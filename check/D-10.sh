#!/usr/bin/env bash
# /check/D-10.sh
# D-10 원격에서 DB 서버로의 접속 제한
#
# TCP 수신 유형과 HBA 파일의 허용, 전체 주소 후보, trust 및 오류를 집계한다.
# [양호] 승인된 IP 주소에서만 PostgreSQL에 접속할 수 있음
# [수동 확인] 실제 적용 규칙의 순서와 네트워크 접근 제어를 승인 목록과 대조한다.
# [기준] 2026 KISA 상세가이드 628쪽
# [실행] sudo bash check/D-10.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=수동 확인 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-10"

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
    fields = query(r"""
        SELECT CASE WHEN btrim(current_setting('listen_addresses')) = '' THEN 0
                    WHEN '*' = ANY(regexp_split_to_array(btrim(current_setting('listen_addresses')), '\s*,\s*'))
                    THEN 2 ELSE 1 END,
               count(*) FILTER (WHERE error IS NULL AND type LIKE 'host%' AND auth_method <> 'reject'),
               count(*) FILTER (WHERE error IS NULL AND type LIKE 'host%' AND auth_method <> 'reject'
                                  AND (address = 'all' OR netmask IN ('0.0.0.0', '::'))),
               count(*) FILTER (WHERE error IS NULL AND type LIKE 'host%' AND auth_method = 'trust'),
               count(*) FILTER (WHERE error IS NOT NULL)
        FROM pg_hba_file_rules
        """).split("|")
    if len(fields) != 5 or any(re.fullmatch(r"[0-9]{1,20}", field) is None for field in fields):
        raise ValueError("PostgreSQL 점검 결과를 해석하지 못했습니다.")
    if fields[0] == "0":
        return 0, "가동 PostgreSQL의 listen_addresses가 비어 있어 TCP 접속을 받지 않습니다."
    return 2, ("TCP 수신 설정 유형 {0}(0=비활성, 1=주소 목록, 2=전체), HBA 파일의 TCP 허용 규칙 {1}건, 전체 주소 허용 후보 {2}건, TCP trust {3}건, 파싱 오류 {4}건. "
            "적용 중인 규칙의 순서와 방화벽을 승인 네트워크와 대조하세요.").format(*fields)


def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=4, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 실행 결과를 확인하지 못했습니다.")
    return result.stdout


def report():
    verdict = 2
    try:
        verdict, evidence = collect_evidence()
    except ValueError as exc:
        evidence = str(exc)
    except (OSError, subprocess.SubprocessError):
        evidence = "PostgreSQL 실행 상태나 설정을 읽지 못했습니다."
    print(json.dumps({"schema_version": 1, "code": CODE,
                      "status": "pass" if verdict == 0 else "fail",
                      "evidence": evidence[:1024]}, ensure_ascii=False))
    return verdict


sys.exit(report())
PY
