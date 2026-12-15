#!/usr/bin/env bash
# /check/D-01.sh
# D-01 기본 계정의 비밀번호, 정책 등을 변경하여 사용
#
# postgres 역할의 로그인 허용, 저장 비밀번호와 trust 인증 규칙을 확인한다. (가이드 PostgreSQL Step 1)
# [양호] postgres 역할이 잠겨 있거나(NOLOGIN), 비밀번호가 설정되고 trust 규칙이 없음
# [취약] postgres 역할이 로그인 가능한데 비밀번호가 없거나 trust 인증으로 접속됨
# [기준값] ALBATROSS_CCE_BASELINE의 "D-01": 없음
#         기준값이 필요한데 없으면 판정을 보류하고 종료 코드 2를 반환한다.
# [기준] 2026 KISA 상세가이드 596쪽
# [실행] sudo bash check/D-01.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=기준값 미지정 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import ipaddress
import json
import os
import re
import subprocess
import sys

CODE = "D-01"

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
            'present', count(*),
            'login', COALESCE(bool_or(rolcanlogin), false),
            'password', COALESCE(bool_or(rolpassword IS NOT NULL), false),
            'trust', (SELECT count(*) FROM pg_hba_file_rules
                      WHERE error IS NULL AND auth_method = 'trust'
                        AND ('postgres' = ANY(user_name) OR 'all' = ANY(user_name))))::text
        FROM pg_authid WHERE rolname = 'postgres'
        """)
    exists = observation("postgres 계정", "있음" if data["present"] else "없음", None, None,
                         "기본 관리자 계정, Patroni 슈퍼유저")
    if not data["present"]:
        exists.update(expected="없음 또는 NOLOGIN", ok=True, decisive=True)
        return (0, "기본 계정 postgres가 없습니다.", [exists],
                "postgres 계정이 없어 기본 계정 비밀번호를 악용할 수 없으므로 양호입니다.")
    login = observation("postgres 로그인", "가능" if data["login"] else "NOLOGIN", None, None,
                        "NOLOGIN으로 잠그면 Patroni가 멈춥니다.")
    password = observation("postgres 비밀번호", "저장됨" if data["password"] else "저장 안 됨(초기 상태)",
                           "저장됨", bool(data["password"]), "값과 해시는 표시하지 않습니다.")
    trust = observation("postgres 적용 trust 규칙", f"{data['trust']}건", "0건", not data["trust"],
                        "pg_hba 사용자 postgres 또는 all, 비밀번호 없이 접속 허용")
    rows = [exists, login, password, trust]
    if not data["login"]:
        login.update(expected="NOLOGIN 또는 비밀번호 설정", ok=True, decisive=True)
        return (0, "기본 계정 postgres가 로그인 불가(NOLOGIN)로 잠겨 있습니다.", rows,
                "postgres 로그인이 NOLOGIN 상태로 막혀 있어 기본 계정으로 접속할 수 없으므로 양호입니다.")
    problems = []
    if not data["password"]:
        problems.append("저장된 비밀번호 없음(초기 상태)")
    if data["trust"]:
        problems.append(f"postgres에 적용되는 trust 규칙 {data['trust']}건")
    if problems:
        login.update(decisive=True)
        for row in (password, trust):
            row["decisive"] = row["ok"] is False
        return (1, "기본 계정 postgres가 로그인 가능하고 " + ", ".join(problems) + "입니다.", rows,
                f"postgres 로그인이 가능한 상태에서 {josa(lead(rows[2:]), '이/가')} 기준(비밀번호 저장, trust 규칙 0건)을 어겨 취약입니다.")
    password["decisive"] = trust["decisive"] = True
    return (0, "기본 계정 postgres에 비밀번호가 설정되어 있고 trust 규칙이 없습니다.", rows,
            "postgres 비밀번호가 저장되어 있고 postgres 적용 trust 규칙이 0건이라 양호입니다.")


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
