#!/usr/bin/env bash
# /check/D-26.sh
# D-26 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정
#
# logging_collector(가이드 PostgreSQL Step 1)와 기관 정책으로 지정한 감사 설정값을 확인한다.
# [양호] logging_collector가 on이고 지정한 감사 설정값이 모두 적용됨
# [취약] logging_collector가 off이거나 지정한 감사 설정값과 다름
# [기준값] ALBATROSS_CCE_BASELINE의 "D-26": {"required_settings": {"log_connections": "on", "log_disconnections": "on", "log_statement": "ddl"}}  # 선택
#         기준값이 필요한데 없으면 판정을 보류하고 종료 코드 2를 반환한다.
# [기준] 2026 KISA 상세가이드 666쪽
# [실행] sudo bash check/D-26.sh (읽기 전용)
# [종료 코드] 0=양호  1=취약  2=기준값 미지정 또는 증거 수집 불가

export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import ipaddress
import json
import os
import re
import subprocess
import sys

CODE = "D-26"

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

SETTING = re.compile(r"[a-z_][a-z0-9_.]{0,62}")
INFO = ("log_connections", "log_disconnections", "log_statement")


def normalized(value):
    if isinstance(value, bool):
        return "on" if value else "off"
    return str(value).strip().lower()


SECRET_SETTING = re.compile(r"conninfo|password|passphrase|secret|key|command")
NOTES = {"logging_collector": "로그를 파일로 저장, 바꾸려면 재시작 필요(postmaster)",
         "log_connections": "접속 기록", "log_disconnections": "접속 종료 기록",
         "log_statement": "SQL 문 기록 범위"}


def hidden(key, text):
    """접속 문자열·명령이 들어갈 수 있는 설정은 값을 보이지 않는다. evidence와 observations에 같이 쓴다."""
    return "(값 숨김)" if SECRET_SETTING.search(key) else text


def shown(key, value):
    return hidden(key, "(설정 없음)" if value is None else str(value))


def inspect():
    required = baseline().get("required_settings") or {}
    if not isinstance(required, dict) or not all(isinstance(key, str) and SETTING.fullmatch(key) for key in required):
        raise ValueError(f"기준값 {CODE}.required_settings는 '설정 이름: 값' 형식이어야 합니다.")
    keys = sorted({"logging_collector", *INFO, *required})
    pairs = ", ".join(f"'{key}', current_setting('{key}', true)" for key in keys)
    values = query_json(f"SELECT json_build_object({pairs})::text")
    summary = ", ".join(f"{key}={values.get(key)}" for key in ("logging_collector", *INFO))
    rows = []
    for key in ["logging_collector", *INFO, *sorted(set(required) - {"logging_collector", *INFO})]:
        if key in required:
            expected, note = normalized(required[key]), "기관 정책(required_settings)"
        elif key == "logging_collector":
            expected, note = "on", ""
        else:
            expected, note = None, "참고(기준값 없음)"
        ok = None if expected is None else normalized(values.get(key)) == expected
        detail = ", ".join(item for item in (NOTES.get(key, ""), note, "노드별 설정") if item)
        rows.append(observation(key, shown(key, values.get(key)),
                                None if expected is None else shown(key, expected), ok, detail))
    collector = rows[0]
    if normalized(values.get("logging_collector")) != "on":
        collector.update(expected="on", ok=False, decisive=True)
        return (1, f"감사 로그 저장(logging_collector)이 꺼져 있습니다. {summary}", rows,
                "logging_collector 설정이 off 상태라(바꾸려면 재시작 필요) 감사 기록이 파일로 남지 않아 취약입니다.")
    different = [f"{key}={hidden(key, values.get(key))}(기준 {hidden(key, normalized(value))})"
                 for key, value in required.items()
                 if normalized(values.get(key)) != normalized(value)]
    if different:
        for row in rows:
            row["decisive"] = row["target"] in required and row["ok"] is False
        return (1, f"감사 로그 정책과 다른 설정 {len(different)}건: {', '.join(different[:10])}", rows,
                f"{josa(lead(rows), '이/가')} 기관 감사 기록 정책(required_settings)과 달라 취약입니다.")
    policy = f", 정책 설정 {len(required)}건 일치" if required else ""
    for row in rows:
        row["decisive"] = row["target"] == "logging_collector" or row["target"] in required
    if required:
        return (0, f"logging_collector가 켜져 있습니다{policy}. {summary}", rows,
                f"{josa(lead(rows), '이/가')} 감사 기록 기준(logging_collector=on, required_settings)과 같아 양호입니다.")
    return (0, f"logging_collector가 켜져 있습니다{policy}. {summary}", rows,
            "logging_collector 설정이 on 상태라 감사 기록이 파일로 남고, 기관 정책 설정은 지정되지 않아 이것만 확인해 양호입니다.")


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
