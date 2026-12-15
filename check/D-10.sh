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


LOCAL = {"localhost", "127.0.0.1", "::1"}


def network(address, netmask):
    if netmask:
        prefix = bin(int(ipaddress.ip_address(netmask))).count("1")
        return ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    return ipaddress.ip_network(address, strict=False)


def within(subnet, allowed):
    """subnet이 허용 CIDR 중 하나에 들어가는지. Python 3.6에는 subnet_of가 없어 범위로 비교한다."""
    return any(subnet.version == item.version and item.network_address <= subnet.network_address
               and subnet.broadcast_address <= item.broadcast_address for item in allowed)


def rule_row(rule, allowed):
    """pg_hba 규칙 요약 한 줄. 판정과 같은 규칙으로 ok를 매긴다(기준값이 없으면 trust만 판단)."""
    address = rule["address"] or "-"
    try:
        subnet = None if address == "samehost" else network(address, rule["netmask"])
    except (TypeError, ValueError):
        subnet = False
    shown = address if not subnet else str(subnet)
    current = " ".join([rule["type"], ",".join(rule["database"] or []), ",".join(rule["user"] or []),
                        shown, rule["method"]])
    if rule["method"] == "trust":
        return observation(f"pg_hba 줄 {rule['line']}", current, "trust 아님", False,
                           "trust: 비밀번호 없이 접속 허용(Patroni pg_hba 설정에서 수정)")
    if subnet is None or (subnet and subnet.is_loopback):
        return observation(f"pg_hba 줄 {rule['line']}", current, "로컬 또는 허용 CIDR 안", True, "로컬 접속")
    if allowed is None:
        return observation(f"pg_hba 줄 {rule['line']}", current, None, None, "원격 허용 규칙(유형 DB 사용자 주소 인증)")
    inside = bool(subnet) and within(subnet, allowed)
    special = {"all": "모든 주소(all)라 허용 CIDR로 제한되지 않음",
               "samenet": "서버와 같은 서브넷(samenet), CIDR로 비교할 수 없음"}
    return observation(f"pg_hba 줄 {rule['line']}", current, "허용 CIDR 안", inside,
                       "원격 허용 규칙" if subnet else special.get(address, "주소를 CIDR로 해석하지 못함"))


def inspect():
    data = query_json("""
        SELECT json_build_object(
            'listen', current_setting('listen_addresses'),
            'rules', COALESCE((SELECT json_agg(json_build_object('line', line_number, 'address', address,
                                   'netmask', netmask, 'method', auth_method, 'type', type,
                                   'database', database, 'user', user_name) ORDER BY line_number)
                               FROM pg_hba_file_rules
                               WHERE error IS NULL AND type LIKE 'host%' AND auth_method <> 'reject'), '[]'))::text
        """)
    listen = {item.strip() for item in data["listen"].split(",") if item.strip()}
    configured = baseline().get("allowed_cidrs")
    try:
        allowed = None if configured is None else [ipaddress.ip_network(item, strict=False) for item in configured]
    except (TypeError, ValueError):
        allowed = None
        invalid = True
    else:
        invalid = False
    listen_row = observation("listen_addresses", data["listen"] or "(비어 있음)", "로컬 전용이면 원격 접속 차단",
                             True if listen <= LOCAL else None, "Patroni가 postgresql.listen 값으로 지정")
    rule_rows = [rule_row(rule, allowed) for rule in data["rules"]]
    rows = [listen_row] + rule_rows
    if not listen:
        listen_row["decisive"] = True
        return (0, "listen_addresses가 비어 있어 TCP 접속을 받지 않습니다.", rows,
                "listen_addresses 설정이 비어 있어 TCP 원격 접속을 받지 않으므로 양호입니다.")
    if listen <= LOCAL:
        listen_row["decisive"] = True
        return (0, f"listen_addresses={data['listen']}로 로컬 루프백에서만 접속을 받습니다.", rows,
                f"listen_addresses 설정값({data['listen']})이 로컬 루프백만 가리켜 로컬에서만 접속을 받으므로 양호입니다.")
    trust = [rule["line"] for rule in data["rules"] if rule["method"] == "trust"]
    if trust:
        for rule, row in zip(data["rules"], rule_rows):
            row["decisive"] = rule["method"] == "trust"
        return (1, f"pg_hba.conf에 원격 trust 규칙이 있습니다(줄 {', '.join(map(str, trust[:10]))}).", rows,
                f"{josa(lead(rows), '이/가')} 비밀번호 없이 접속을 허용하는 trust 규칙이라 취약입니다.")
    if configured is None:
        for row in rule_rows:
            row["decisive"] = row["ok"] is None
        remote = [row for row in rule_rows if row["decisive"]]
        subject = f"원격 허용 규칙 {lead(remote)}의 주소가" if remote else "원격 허용 규칙이 없는 현재 상태가"
        rows.insert(0, baseline_row("allowed_cidrs", "원격 접속을 허용할 CIDR 목록"))
        return (2, (f"listen_addresses={data['listen']}, 원격 허용 규칙 {len(data['rules'])}건. " + missing("allowed_cidrs")),
                rows,
                f"{josa(f'기준값 {CODE}.allowed_cidrs', '이/가')} 없어 {subject} 기관이 허용한 대역인지 사람이 확인해야 하며, "
                f"{CODE}.allowed_cidrs 값을 지정하면 자동 판정됩니다.")
    if invalid:
        raise ValueError(f"기준값 {CODE}.allowed_cidrs는 CIDR 문자열 목록이어야 합니다.")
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
        if not within(subnet, allowed):
            outside.append(f"줄 {rule['line']}({subnet})")
    if outside:
        for row in rule_rows:
            row["decisive"] = row["ok"] is False
        return (1, f"허용 CIDR({listed(configured)}) 밖의 접속 허용 규칙 {len(outside)}건: {listed(outside)}", rows,
                f"{josa(lead(rows), '이/가')} 허용 CIDR({listed(configured, 3)}) 밖의 주소에서 접속을 허용해 취약입니다.")
    for row in rule_rows:
        row["decisive"] = True
    evidence = (f"listen_addresses={data['listen']}, 원격 허용 규칙 {len(data['rules'])}건이 "
                f"모두 허용 CIDR({listed(configured)}) 안에 있습니다.")
    if not rule_rows:
        listen_row["decisive"] = True
        return 0, evidence, rows, "listen_addresses 설정은 원격 접속을 받지만 접속을 허용하는 pg_hba 규칙이 없어 양호입니다."
    return 0, evidence, rows, f"{josa(lead(rows), '이/가')} 모두 허용 CIDR({listed(configured, 3)}) 안에 있어 양호입니다."


def command(*args):
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=4, check=False)
    if result.returncode:
        raise ValueError(f"{args[0]} 실행 결과를 확인하지 못했습니다.")
    return result.stdout


# >>> observations 공통: 12개 check에 같은 내용으로 들어 있다. 고칠 때는 모두 함께 고친다.
OBSERVATION_LIMIT = 30
OBSERVATION_TEXT = 200
REASON_TEXT = 600  # albatross-mgmt가 verdict_reason을 600자에서 자른다.
LEAD_TEXT = 200  # 이유에 넣는 대상 이름 목록의 길이. 첫 이름 하나는 길어도 넣는다.


def clip(value, limit=OBSERVATION_TEXT):
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def observation(target, current, expected=None, ok=None, note="", decisive=False):
    """표 한 줄. 비밀번호·해시·접속 문자열·인증서·키 내용은 넣지 않는다."""
    return {"target": clip(target), "current": clip(current),
            "expected": None if expected is None else clip(expected),
            "ok": ok, "note": clip(note), "decisive": bool(decisive)}


def baseline_row(key, wanted):
    return observation(f"기준값 {CODE}.{key}", "미지정", wanted, None,
                       "지정하면 자동 판정됩니다.", True)


def ordered(rows):
    """판정을 정한 행, 기준 미충족 행, 나머지 순서. 같은 묶음 안에서는 수집 순서를 지킨다."""
    return sorted(rows, key=lambda row: (not row["decisive"], row["ok"] is not False))


def bounded(rows):
    rows = ordered(rows)
    if len(rows) <= OBSERVATION_LIMIT:
        return rows
    hidden = len(rows) - (OBSERVATION_LIMIT - 1)
    return rows[:OBSERVATION_LIMIT - 1] + [observation(
        "(생략)", f"{hidden}개 더 있음", note=f"최대 {OBSERVATION_LIMIT}개까지 표시합니다.")]


def lead(rows, limit=3):
    """판정을 정한 대상 이름 앞부분. bounded()가 남기는 행 안에 항상 들어 있다.
    이유가 REASON_TEXT를 넘지 않도록 이름 목록은 LEAD_TEXT 안에서 최대 limit개만 넣는다."""
    names = [row["target"] for row in ordered(rows) if row["decisive"]]
    shown = names[:1]
    for name in names[1:limit]:
        if len(", ".join(shown + [name])) > LEAD_TEXT:
            break
        shown.append(name)
    text = ", ".join(shown)
    return text + (f" 외 {len(names) - len(shown)}개" if len(names) > len(shown) else "")


PARTICLES = {"이/가": "(이)가", "을/를": "을(를)", "은/는": "은(는)", "과/와": "과(와)"}


def josa(word, pair):
    """word에 조사를 붙인다. pair는 '받침 있음/없음' 순서("이/가" 등). 한글은 받침으로, 숫자는 읽는 소리로
    고른다. 영문 등으로 끝나 읽는 소리를 알 수 없으면 "(이)가"처럼 둘 다 적는다. 끝의 괄호 설명은 건너뛴다."""
    text = str(word)
    base = re.sub(r"\s*\([^()]*\)$", "", text).rstrip() or text
    last = base[-1:]
    if "가" <= last <= "힣":
        final = (ord(last) - 0xAC00) % 28 != 0
    elif last.isdigit():
        final = last in "013678"
    else:
        return text + PARTICLES[pair]
    return text + pair.split("/")[0 if final else 1]


def unresolved_reason(evidence):
    return (f"자동 판정에 필요한 정보를 얻지 못해(원인: {evidence.rstrip('.')}) 사람이 PostgreSQL 가동 상태, "
            "접속 권한, 기준값 형식을 확인한 뒤 다시 점검해야 합니다.")
# <<< observations 공통


# >>> fix_snippet 공통: 12개 check에 같은 내용으로 들어 있다. 고칠 때는 모두 함께 고친다.
SNIPPET_LINES = 20
SNIPPET_TEXT = 200
COMMENT = {"sql": "--", "ini": "#", "shell": "#", "json": "//"}
WRITER = "실행: writer(primary)에서만"
EVERY_NODE = "실행: 모든 노드에서 각각"
APPROVE = "현재 상태를 그대로 승인하는 값입니다. 불필요한 항목을 빼고 넣으세요"
JSON_HEADER = "cce-baseline.json 최상위 객체에 추가(앞 항목 뒤 쉼표 필요, // 주석은 지우고 넣기) | 재시작: 불필요"
# albatross-mgmt SECRET_PATTERNS와 같은 대상에 SQL 비밀번호 상수(PASSWORD '…')를 더했다.
# 하나라도 걸리면 조각 전체를 버린다(줄만 빼면 잘못된 조치가 됨).
SNIPPET_SECRETS = (
    re.compile(r"\bPASSWORD\s+E?'", re.I),
    re.compile(r"-----BEGIN [A-Z0-9 ]*-----"),
    re.compile(r"SCRAM-SHA-256\$[^\s,;'\"]+"),
    re.compile(r"\bmd5[0-9a-fA-F]{32}\b"),
    re.compile(r"\bpostgres(?:ql)?://\S+", re.I),
    re.compile(r"\b(\w*password|PGPASSWORD|sslkey)(\s*[=:]\s*)(?!\(값 숨김\))(?:'[^']*'|\"[^\"]*\"|[^\s,;]+)", re.I),
)


def quoted(name):
    """SQL 식별자. 큰따옴표는 두 번 쓴다."""
    return '"' + str(name).replace('"', '""') + '"'


def literal(value):
    """SQL 문자열 상수. 작은따옴표는 두 번 쓴다."""
    return "'" + str(value).replace("'", "''") + "'"


def fix_line(language, code, current, warn=""):
    """실행 줄 하나. 끝에 '현재:' 주석(필요하면 주의 문구)을 붙인다. 200자를 넘으면 현재값만 줄이고,
    실행 부분이 너무 길면 실행 줄 대신 안내 주석을 돌려준다."""
    mark = COMMENT[language]
    tail = f"   {mark} 현재: "
    extra = f" | {warn}" if warn else ""
    room = SNIPPET_TEXT - len(code) - len(tail) - len(extra)
    if room < 10:
        return note_line(language, "줄이 너무 길어 생략했습니다. 현재 상태 표를 참고해 직접 고치세요", current)
    return code + tail + clip(current, room) + extra


def note_line(language, text, current=None):
    """주석만 있는 줄. current가 있으면 끝에 '(현재: …)'를 붙인다."""
    mark = COMMENT[language]
    if current is None:
        return clip(f"{mark} {text}", SNIPPET_TEXT)
    tail = f" (현재: {clip(current, 80)})"
    return clip(f"{mark} {text}", SNIPPET_TEXT - len(tail)) + tail


def json_key(key, value, current, comma=True):
    """JSON 조각 한 줄. 현재값은 // 주석으로 붙인다."""
    code = json.dumps(key, ensure_ascii=False) + ": " + json.dumps(value, ensure_ascii=False) + ("," if comma else "")
    return fix_line("json", code, current)


def baseline_missing(rows):
    return any(row["target"].startswith(f"기준값 {CODE}.") and row["current"] == "미지정" for row in rows)


def failed(rows):
    return [row for row in rows if row["ok"] is False]


def protected(row):
    return "보호 역할" in (row.get("note") or "")


def finished(made):
    """(언어, 제목, 머리 줄, 줄 목록[, 꼬리 줄 목록])을 결과 형식으로 만든다. 머리 줄 포함 최대 20줄, 줄당 200자.
    넘치면 가운데 줄을 줄이고 생략 수를 적는다. 꼬리 줄(reload, JSON 닫는 괄호)은 항상 남긴다."""
    if not made:
        return None
    language, title, header, lines = made[:4]
    footer = list(made[4]) if len(made) > 4 else []
    lines = [line for line in lines if line]
    if not lines:
        return None
    mark = COMMENT[language]
    room = SNIPPET_LINES - 1 - len(footer)
    if len(lines) > room:
        rest = len(lines) - (room - 1)
        lines = lines[:room - 1] + [f"{mark} … 외 {rest}줄은 현재 상태 표(observations)를 참고해 같은 방식으로 고치세요."]
    body = [note_line(language, header)] + lines + footer
    body = [line[:SNIPPET_TEXT] for line in body]
    title = clip(title)
    text = "\n".join([title] + body)
    if any(pattern.search(text) for pattern in SNIPPET_SECRETS):
        return None
    return {"language": language, "title": title, "lines": body}


def fix_snippet(status, rows):
    """양호·수집 실패면 None. 취약이면 기준을 어긴 설정만 고치는 줄, 기준값 누락으로 수동 확인이면
    cce-baseline.json에 넣을 조각. 비밀번호·해시·접속 문자열·키는 넣지 않는다."""
    if status == "pass" or not rows or (status == "unknown" and not baseline_missing(rows)):
        return None
    try:
        return finished(fix(status, rows))
    except Exception:  # 조각을 만들지 못해도 점검 결과는 그대로 낸다.
        return None
# <<< fix_snippet 공통


def permitted(address, allowed):
    """고칠 줄의 주소가 이미 허용 CIDR 안(또는 로컬)인지. 해석할 수 없으면 밖으로 본다."""
    if address == "samehost":
        return True
    try:
        subnet = network(address, None)
        return subnet.is_loopback or within(subnet, [ipaddress.ip_network(item, strict=False) for item in allowed])
    except (TypeError, ValueError):
        return False


def loopback(address):
    """127.0.0.0/8·::1/128 안의 주소(또는 localhost)인지. 해석할 수 없으면 원격으로 본다."""
    if address == "localhost":
        return True
    try:
        return network(address, None).is_loopback
    except (TypeError, ValueError):
        return False


def fix(status, rows):
    """기준을 어긴 pg_hba 규칙을 고친 줄로 보여 준다(trust → scram-sha-256, 허용 CIDR 밖 → 허용 CIDR)."""
    rules = [row for row in rows if row["target"].startswith("pg_hba 줄 ")]
    if status == "unknown":
        remote = [row["current"].split()[3] for row in rules if row["ok"] is None and len(row["current"].split()) == 5]
        line = json_key(CODE, {"allowed_cidrs": ["<VPC CIDR, 예: 10.0.0.0/16>"]},
                        "기준값 미지정, 원격 허용 주소 " + (", ".join(remote) or "없음"), comma=False)
        return "json", f"{CODE} 기준값 추가 — 자리표시자를 Terraform VPC CIDR로 바꾸세요", JSON_HEADER, [line]
    allowed = baseline().get("allowed_cidrs") or []
    lines, cautions = [], []
    for row in failed(rules):
        parts = row["current"].split()
        number = row["target"][len("pg_hba 줄 "):]
        if len(parts) != 5:
            lines.append(note_line("ini", f"pg_hba {number}행은 직접 고치세요", row["current"]))
            continue
        kind, database, user, address, method = parts
        if method == "trust" and loopback(address):
            cautions.append(note_line("ini", "주의! Patroni·로컬 복제가 이 규칙을 쓸 수 있습니다. 바꾸기 전에 확인하세요.",
                                      f"{number}행 {row['current']}"))
            continue
        if method == "trust":
            method = "scram-sha-256"
        if allowed and not permitted(address, allowed):
            address = allowed[0]
        lines.append(fix_line("ini", " ".join([kind, database, user, address, method]), f"{number}행 {row['current']}"))
    if allowed and len(allowed) > 1:
        lines.append(note_line("ini", f"허용 CIDR이 여러 개면 맞는 대역으로 바꾸세요: {', '.join(allowed)}"))
    return ("ini", "pg_hba.conf 고칠 줄",
            f"{EVERY_NODE} pg_hba.conf(Patroni는 patronictl edit-config의 postgresql.pg_hba) 수정 후 reload | 재시작: 불필요",
            cautions + lines)


def collect_evidence():
    """판정과 evidence만 돌려준다(기존 호출 호환)."""
    return inspect()[:2]


def report():
    verdict, rows, reason = 2, [], None
    try:
        verdict, evidence, rows, reason = inspect()
    except ValueError as exc:
        evidence = str(exc)
    except (OSError, subprocess.SubprocessError):
        evidence = "PostgreSQL 실행 상태나 설정을 읽지 못했습니다."
    print(json.dumps({"schema_version": 1, "code": CODE,
                      "status": "pass" if verdict == 0 else "fail" if verdict == 1 else "unknown",
                      "evidence": evidence[:1024],
                      "verdict_reason": clip(reason or unresolved_reason(evidence), REASON_TEXT),
                      "observations": bounded(rows),
                      "fix_snippet": fix_snippet({0: "pass", 1: "fail"}.get(verdict, "unknown"), rows)}, ensure_ascii=False))
    return verdict


sys.exit(report())
PY
