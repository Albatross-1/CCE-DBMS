#!/usr/bin/env bash
# Standalone, read-only CCE check. Exit 0/pass, 1/fail, 2/manual.
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
exec /usr/bin/python3 -I -B - <<'PY'
import json
import subprocess
import sys

CODE = "D-14"

import re
import os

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

from pathlib import Path
import pwd
import stat


def owner_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"UID {uid}"


def inspect():
    data = json.loads(query("""
        SELECT json_build_object(
            'config', current_setting('config_file'),
            'hba', current_setting('hba_file'),
            'ident', current_setting('ident_file'),
            'included', coalesce((SELECT json_agg(DISTINCT sourcefile)
                                  FROM pg_file_settings WHERE sourcefile IS NOT NULL), '[]'),
            'config_error', EXISTS (SELECT 1 FROM pg_file_settings WHERE error IS NOT NULL),
            'data', current_setting('data_directory'),
            'log_dir', current_setting('log_directory'),
            'collector', current_setting('logging_collector'))
    """))
    try:
        postgres = pwd.getpwnam("postgres")
    except KeyError:
        return "unknown", "postgres 운영체제 계정을 확인하지 못했습니다.", [], None
    paths = {Path(path): 0o640 for path in [data["config"], data["hba"], data["ident"], *data["included"]]}
    kinds = {Path(path): "포함 설정 파일" for path in data["included"]}
    kinds.update({Path(data["config"]): "주 설정 파일(config_file)", Path(data["hba"]): "접속 제어(hba_file)",
                  Path(data["ident"]): "사용자 매핑(ident_file)"})
    history = Path(postgres.pw_dir, ".psql_history")
    try:
        history.lstat()
    except FileNotFoundError:
        pass
    else:
        paths[history] = 0o600
        kinds[history] = "psql 명령 기록"

    rows = []
    unresolved = data["collector"] != "on" or data["config_error"]
    if data["collector"] != "on":
        rows.append(observation("logging_collector", data["collector"], "on", None,
                                "꺼져 있으면 로그 파일 위치를 자동으로 찾지 못함"))
    if data["config_error"]:
        rows.append(observation("pg_file_settings 오류", "있음", "없음", None,
                                "설정 파일에 오류가 있어 포함 파일 목록을 믿을 수 없음"))
    if data["collector"] == "on":
        log_dir = Path(data["data"]) / data["log_dir"]
        try:
            logs = [path for path in log_dir.iterdir() if path.is_file()]
            unresolved |= not logs
            if not logs:
                rows.append(observation(str(log_dir), "로그 파일 없음", None, None, "로그 디렉터리(log_directory)"))
            for path in logs:
                paths.setdefault(path, 0o640)
                kinds.setdefault(path, "로그 파일")
        except OSError:
            unresolved = True
            rows.append(observation(str(log_dir), "읽지 못함", None, None, "로그 디렉터리(log_directory)"))

    def unchecked(path, reason):
        rows.append(observation(str(path), "확인 못 함", f"{paths[path]:04o} 이하, 소유 root 또는 postgres", None,
                                f"{kinds.get(path, '주요 파일')}, {reason}"))

    verified = 0
    failure = None
    for path, maximum in sorted(paths.items()):
        if not path.is_absolute():
            unresolved = True
            unchecked(path, "절대 경로가 아님")
            continue
        try:
            info = path.lstat()
        except OSError:
            unresolved = True
            unchecked(path, "파일 정보를 읽지 못함")
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            unresolved = True
            unchecked(path, "일반 파일이 아니거나 하드 링크가 있음")
            continue
        try:
            xattrs = os.listxattr(path, follow_symlinks=False)
        except OSError:
            unresolved = True
            unchecked(path, "확장 속성을 읽지 못함")
            continue
        if any(name != "security.selinux" for name in xattrs):
            unresolved = True
            unchecked(path, "SELinux 외 확장 속성(ACL 등)이 있음")
            continue
        mode = stat.S_IMODE(info.st_mode)
        ok = info.st_uid in {0, postgres.pw_uid} and not mode & ~maximum
        rows.append(observation(str(path), f"{mode:04o}, 소유 {owner_name(info.st_uid)}",
                                f"{maximum:04o} 이하, 소유 root 또는 postgres", ok, kinds.get(path, "주요 파일")))
        if not ok and failure is None:
            failure = f"{path} UID {info.st_uid} 권한 {mode:04o}, 허용 권한 {maximum:04o} 이하"
        if ok and failure is None:
            verified += 1
    if failure:
        for row in rows:
            row["decisive"] = row["ok"] is False
        return ("fail", failure, rows,
                f"{lead(rows)}의 권한 비트 또는 소유자가 기준(허용 권한 이하, root 또는 postgres 소유)을 넘어 취약입니다.")
    if unresolved:
        for row in rows:
            row["decisive"] = row["ok"] is None
        return ("unknown", f"주요 파일 {verified}개 확인. 일부 경로나 외부 로그 파일을 확인해야 합니다.", rows,
                f"{lead(rows)} 항목은 자동으로 확인하지 못해 사람이 해당 파일과 로그 위치의 소유자·권한을 직접 확인해야 하며, "
                "D-14는 기준값이 없는 항목이라 기준값으로는 자동 판정되지 않습니다.")
    for row in rows:
        row["decisive"] = True
    return ("pass", f"주요 파일 {verified}개에서 허용 소유자와 권한 기준 충족", rows,
            f"주요 파일 {josa(lead(rows), '이/가')} 허용 권한 이하이고 root 또는 postgres 소유라 양호입니다.")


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


def fix(status, rows):
    """허용 권한을 넘는 비트를 빼고(chmod), root·postgres가 아닌 소유자는 주의 주석으로만 알린다."""
    import shlex
    lines = []
    for row in failed(rows):
        path, current, expected = row["target"], row["current"], row["expected"] or ""
        mode_text, separator, owner = current.partition(", 소유 ")
        if not separator or path.endswith("…") or not path.startswith("/"):
            lines.append(note_line("shell", "경로가 길거나 형식이 달라 생략했습니다. 현재 상태 표를 보고 직접 고치세요", current))
            continue
        mode, maximum = int(mode_text, 8), int(expected.split()[0], 8)
        if mode & ~maximum:
            lines.append(fix_line("shell", f"chmod {mode & maximum:04o} {shlex.quote(path)}", current))
        if owner not in ("root", "postgres"):
            lines.append(note_line("shell", f"주의! {path}: 소유자가 root·postgres가 아니라 자동 조치 대상이 아닙니다. "
                                            "소유자를 확인한 뒤 바꾸세요.", current))
    return "shell", "설정·로그 파일 권한 조정", f"{EVERY_NODE}(노드마다 파일이 따로 있음), root로 | 재시작: 불필요", lines


def check():
    """판정과 evidence만 돌려준다(기존 호출 호환)."""
    return inspect()[:2]


def report():
    rows, reason = [], None
    try:
        status, evidence, rows, reason = inspect()
    except ValueError as exc:
        status, evidence = "unknown", str(exc)
    except (OSError, subprocess.SubprocessError):
        status, evidence = "unknown", "실행 상태나 파일을 읽지 못했습니다."
    print(json.dumps({"schema_version": 1, "code": CODE,
                      "status": status,
                      "evidence": evidence[:1024],
                      "verdict_reason": clip(reason or unresolved_reason(evidence), REASON_TEXT),
                      "observations": bounded(rows),
                      "fix_snippet": fix_snippet(status, rows)}, ensure_ascii=False))
    return {"pass": 0, "fail": 1, "unknown": 2}[status]


sys.exit(report())
PY
