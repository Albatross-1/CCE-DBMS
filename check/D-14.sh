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
                      "observations": bounded(rows)}, ensure_ascii=False))
    return {"pass": 0, "fail": 1, "unknown": 2}[status]


sys.exit(report())
PY
