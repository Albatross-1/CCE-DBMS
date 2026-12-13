#!/usr/bin/env bash
# /check/D-10.sh
# D-10 원격에서 DB 서버로의 접속 제한
#
# postgresql.conf의 listen_addresses와 pg_hba.conf의 host 규칙 주소를 허용 CIDR과 대조한다. (가이드 PostgreSQL Step 1~3)
# [양호] TCP 접속을 받지 않거나, 모든 host 규칙이 허용 CIDR 안의 지정 IP이고 trust가 없음
# [취약] 전체 주소(all, 0.0.0.0/0 등)·허용 범위 밖 주소를 허용하거나 원격 trust 규칙이 있음
# [기준값] ALBATROSS_CCE_BASELINE의 "D-10": {"allowed_cidrs": ["10.0.0.0/16"]}  # Terraform의 VPC/서브넷 CIDR
#         기준값이 필요한데 없으면 판정을 보류하고 종료 코드 2를 반환한다.
# [기준] 2026 KISA 상세가이드 628쪽
# [실행] sudo bash check/D-10.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=기준값 미지정 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import ipaddress
import json
import os
import re
import subprocess
import sys

CODE = "D-10"

UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")
DATABASE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}")


def query(statement, database="postgres"):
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
                   "-U", "postgres", "-d", database, "-v", "ON_ERROR_STOP=1", "-c", statement).strip()


def query_json(statement, database="postgres"):
    output = query(statement, database)
    try:
        return json.loads(output)
    except ValueError:
        raise ValueError("PostgreSQL 점검 결과를 해석하지 못했습니다.") from None


def databases():
    """접속 가능한 비템플릿 DB와 이름 형식 때문에 건너뛴 DB 수를 돌려준다."""
    names = query_json("SELECT COALESCE(json_agg(datname ORDER BY datname), '[]')::text "
                       "FROM pg_database WHERE datallowconn AND NOT datistemplate")
    usable = [name for name in names if isinstance(name, str) and DATABASE_NAME.fullmatch(name)]
    return usable, len(names) - len(usable)


def baseline():
    """mgmt가 ALBATROSS_CCE_BASELINE으로 넘긴 기준값 중 이 항목의 값을 읽는다."""
    try:
        data = json.loads(os.environ.get("ALBATROSS_CCE_BASELINE") or "{}")
    except ValueError:
        raise ValueError("ALBATROSS_CCE_BASELINE이 올바른 JSON이 아닙니다.") from None
    section = data.get(CODE) if isinstance(data, dict) else None
    return section if isinstance(section, dict) else {}


def names(section, key):
    """기준값의 이름 목록을 집합으로 돌려준다. 지정하지 않았으면 None."""
    value = section.get(key)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ValueError(f"기준값 {CODE}.{key}는 문자열 목록이어야 합니다.")
    return set(value)


def listed(values, limit=10):
    values = sorted(values)
    text = ", ".join(values[:limit]) or "없음"
    return text + (f" 외 {len(values) - limit}개" if len(values) > limit else "")


def missing(key):
    return f"기준값 {CODE}.{key}가 지정되지 않아 판정을 보류합니다."

LOCAL = {"localhost", "127.0.0.1", "::1"}


def network(address, netmask):
    if netmask:
        prefix = bin(int(ipaddress.ip_address(netmask))).count("1")
        return ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    return ipaddress.ip_network(address, strict=False)


def collect_evidence():
    data = query_json("""
        SELECT json_build_object(
            'listen', current_setting('listen_addresses'),
            'rules', COALESCE((SELECT json_agg(json_build_object('line', line_number, 'address', address,
                                   'netmask', netmask, 'method', auth_method) ORDER BY line_number)
                               FROM pg_hba_file_rules
                               WHERE error IS NULL AND type LIKE 'host%' AND auth_method <> 'reject'), '[]'))::text
        """)
    listen = {item.strip() for item in data["listen"].split(",") if item.strip()}
    if not listen:
        return 0, "listen_addresses가 비어 있어 TCP 접속을 받지 않습니다."
    if listen <= LOCAL:
        return 0, f"listen_addresses={data['listen']}로 로컬 루프백에서만 접속을 받습니다."
    trust = [rule["line"] for rule in data["rules"] if rule["method"] == "trust"]
    if trust:
        return 1, f"pg_hba.conf에 원격 trust 규칙이 있습니다(줄 {', '.join(map(str, trust[:10]))})."
    configured = baseline().get("allowed_cidrs")
    if configured is None:
        return 2, (f"listen_addresses={data['listen']}, 원격 허용 규칙 {len(data['rules'])}건. " + missing("allowed_cidrs"))
    try:
        allowed = [ipaddress.ip_network(item, strict=False) for item in configured]
    except (TypeError, ValueError):
        raise ValueError(f"기준값 {CODE}.allowed_cidrs는 CIDR 문자열 목록이어야 합니다.") from None
    outside = []
    for rule in data["rules"]:
        address = rule["address"]
        if address == "samehost":
            continue
        try:
            subnet = network(address, rule["netmask"])
        except (TypeError, ValueError):
            outside.append(f"줄 {rule['line']}({address})")
            continue
        if subnet.is_loopback:
            continue
        if not any(subnet.version == item.version and subnet.subnet_of(item) for item in allowed):
            outside.append(f"줄 {rule['line']}({subnet})")
    if outside:
        return 1, f"허용 CIDR({listed(configured)}) 밖의 접속 허용 규칙 {len(outside)}건: {listed(outside)}"
    return 0, (f"listen_addresses={data['listen']}, 원격 허용 규칙 {len(data['rules'])}건이 "
               f"모두 허용 CIDR({listed(configured)}) 안에 있습니다.")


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
                      "status": "pass" if verdict == 0 else "fail" if verdict == 1 else "unknown",
                      "evidence": evidence[:1024]}, ensure_ascii=False))
    return verdict


sys.exit(report())
PY
