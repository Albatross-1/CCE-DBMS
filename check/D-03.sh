#!/usr/bin/env bash
# /check/D-03.sh
# D-03 비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정
#
# 비밀번호 있는 로그인 역할의 유효기간(VALID UNTIL)과 복잡도 적용 방식을 기관 정책값과 대조한다.
# [양호] 모든 비밀번호에 정책 일수 이내의 만료일이 있고 복잡도 정책(passwordcheck 또는 외부 인증)이 적용됨
# [취약] 만료일이 없거나 정책 일수를 넘는 비밀번호가 있거나, 복잡도 정책이 적용되지 않음
# [기준값] ALBATROSS_CCE_BASELINE의 "D-03": {"max_password_days": 90, "complexity": "passwordcheck"}  # complexity: passwordcheck | external
#         기준값이 필요한데 없으면 판정을 보류하고 종료 코드 2를 반환한다.
# [기준] 2026 KISA 상세가이드 603쪽
# [실행] sudo bash check/D-03.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=기준값 미지정 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import ipaddress
import json
import os
import re
import subprocess
import sys

CODE = "D-03"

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

def inspect():
    data = query_json("""
        SELECT json_build_object(
            'roles', COALESCE((SELECT json_agg(json_build_object('name', rolname, 'days',
                CASE WHEN rolvaliduntil IS NULL OR NOT isfinite(rolvaliduntil) THEN NULL
                     ELSE ceil(extract(epoch FROM rolvaliduntil - CURRENT_TIMESTAMP) / 86400) END,
                'protected', rolname = 'postgres' OR rolsuper OR rolreplication))
                FROM pg_authid WHERE rolcanlogin AND rolpassword IS NOT NULL), '[]'),
            'preload', current_setting('shared_preload_libraries'),
            'password_rules', (SELECT count(*) FROM pg_hba_file_rules
                               WHERE error IS NULL AND type LIKE 'host%'
                                 AND auth_method IN ('md5', 'scram-sha-256', 'password')))::text
        """)
    section = baseline()
    max_days, complexity = section.get("max_password_days"), section.get("complexity")
    unlimited = {role["name"] for role in data["roles"] if role["days"] is None}
    summary = f"비밀번호 있는 로그인 역할 {len(data['roles'])}개, 만료일 미설정 {len(unlimited)}개"
    libraries = {item.strip() for item in data["preload"].split(",") if item.strip()}
    preload = observation("shared_preload_libraries", data["preload"] or "(비어 있음)", None, None,
                          "passwordcheck 복잡도 모듈, 바꾸려면 재시작 필요")
    rules = observation("비밀번호 방식 원격 규칙(pg_hba)", f"{data['password_rules']}건", None, None,
                        "md5·scram-sha-256·password, 외부 인증 기준에서는 0건이어야 함")

    def expiry(role):
        days = role["days"]
        current = "만료일 미설정" if days is None else f"{days}일 후 만료" if days > 0 else f"만료됨({-days}일 전)"
        note = "보호 역할(자동 조치 제외)" if role["protected"] else ""
        return observation(role["name"], current, None, None, note)

    role_rows = [expiry(role) for role in data["roles"]]
    if max_days is None or complexity is None:
        rows = [baseline_row("max_password_days/complexity",
                             "최대 사용 일수(양의 정수), passwordcheck 또는 external"), preload, rules] + role_rows
        for row in rows:
            row["decisive"] = True
        checked = f"역할 {lead(role_rows)}의 만료일과 " if role_rows else ""
        return (2, summary + ". " + missing("max_password_days/complexity"), rows,
                f"{josa(f'기준값 {CODE}.max_password_days/complexity', '이/가')} 없어 {checked}shared_preload_libraries의 복잡도 모듈이 "
                f"기관 정책에 맞는지 사람이 확인해야 하며, {CODE}.max_password_days 값과 {CODE}.complexity 값을 "
                "지정하면 자동 판정됩니다.")
    if not isinstance(max_days, int) or max_days <= 0 or complexity not in ("passwordcheck", "external"):
        raise ValueError(f"기준값 {CODE}의 max_password_days(양의 정수)와 complexity(passwordcheck|external)를 확인하세요.")
    too_long = {role["name"] for role in data["roles"] if role["days"] is not None and role["days"] > max_days}
    for role, row in zip(data["roles"], role_rows):
        row.update(expected=f"{max_days}일 이내 만료",
                   ok=role["days"] is not None and role["days"] <= max_days)
    if complexity == "passwordcheck":
        enforced = "passwordcheck" in libraries
        rule = "passwordcheck 모듈 " + ("적용" if enforced else "미적용")
        policy = preload
        preload.update(expected="passwordcheck 포함", ok=enforced)
    else:
        enforced = data["password_rules"] == 0
        rule = f"외부 인증 기준, 비밀번호 방식 원격 규칙 {data['password_rules']}건"
        policy = rules
        rules.update(expected="0건", ok=enforced)
    rows = [preload, rules] + role_rows
    problems = []
    if unlimited:
        problems.append(f"만료일 미설정: {listed(unlimited)}")
    if too_long:
        problems.append(f"{max_days}일 초과: {listed(too_long)}")
    if not enforced:
        problems.append(f"복잡도 정책 미적용({rule})")
    if problems:
        for row in rows:
            row["decisive"] = row["ok"] is False
        return (1, summary + ". " + "; ".join(problems), rows,
                f"{josa(lead(rows), '이/가')} 비밀번호 사용기간({max_days}일 이내 만료) 또는 복잡도 기준을 어겨 취약입니다.")
    for row in [policy] + role_rows:
        row["decisive"] = True
    if not role_rows:
        rows.append(observation("비밀번호 있는 로그인 역할", "0개", f"{max_days}일 이내 만료", True, "", True))
    return (0, f"{summary}. 모든 비밀번호가 {max_days}일 이내 만료, {rule}", rows,
            f"{josa(lead(rows), '이/가')} 비밀번호 사용기간({max_days}일 이내 만료)과 복잡도 기준을 만족해 양호입니다.")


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
                      "observations": bounded(rows)}, ensure_ascii=False))
    return verdict


sys.exit(report())
PY
