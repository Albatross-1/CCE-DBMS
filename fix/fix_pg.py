"""PostgreSQL 상태 조회, 백업 기록, 롤백 (CCE-DBMS fix 공통). Python 3.6 이상.

접속은 check 스크립트와 같다: runuser -u postgres -- psql -h /var/run/postgresql (비밀번호 없음).
postgresql.conf, pg_hba.conf, patroni.yml은 읽거나 고치지 않는다.

manifest.json의 "pg" 구역
  node      백업한 노드: hostname, machine_id, system_identifier, role
  settings  ALTER SYSTEM 기록: name, auto_before(없으면 null), value_before, auto_after, value_after
            노드마다 postgresql.auto.conf에 저장되고 복제되지 않으므로 백업한 노드에서만 롤백한다.
  roles     역할 속성 기록(D-02, D-03에서 사용 예정). 복제되므로 같은 클러스터의 현재 primary에서 롤백한다.
"""
import importlib.util
import json
import os
import pwd
import re
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

SOCKET_DIR = "/var/run/postgresql"
PORT = "5432"
UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")
SETTING_NAME = re.compile(r"[a-z_][a-z0-9_.]{0,62}")
# reload로 바뀌는 설정만 다룬다. backend·superuser-backend는 reload 뒤 새 접속부터 적용된다.
# postmaster(logging_collector 등)와 internal은 재시작이 필요하거나 바꿀 수 없어 자동 조치하지 않는다.
RELOADABLE = {"sighup", "superuser", "user", "backend", "superuser-backend"}
# 이 값으로 바꾸면 비밀번호가 든 문장(ALTER ROLE ... PASSWORD)이 로그에 남을 수 있어 동의가 필요하다.
# mod는 ddl을 포함한다.
CONSENT_VALUES = {"log_statement": {"ddl", "mod", "all"}}
# -1이 아니면 기준 시간을 넘긴 문장 전체가 로그에 남는다.
CONSENT_UNLESS_DISABLED = {"log_min_duration_statement"}
NUMERIC = {"integer", "real"}
# PostgreSQL GUC 단위(대소문자 구분). 값은 같은 표의 기본 크기 배수.
MEMORY_UNITS = {"B": 1, "kB": 1024, "MB": 1024 ** 2, "GB": 1024 ** 3, "TB": 1024 ** 4}
TIME_UNITS = {"us": 0.001, "ms": 1.0, "s": 1000.0, "min": 60000.0, "h": 3600000.0, "d": 86400000.0}
NUMBER = re.compile(r"([-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)\s*([A-Za-z]+)?")
BOOL_WORDS = {"on": "on", "true": "on", "yes": "on", "1": "on", "off": "off", "false": "off", "no": "off", "0": "off"}
RELOAD_WAIT = 0.5
RELOAD_TRIES = 20
STDERR_LIMIT = 300
STDERR_MARKERS = ("ERROR:", "FATAL:", "PANIC:", "error:")


class FixError(Exception):
    pass


class SettingMissing(FixError):
    """pg_settings에 없는 설정(확장 미적재 등)."""


class BaselineMissing(FixError):
    """필요한 기준값이 지정되지 않음. CLI 종료 코드 2."""


class InvalidRequest(FixError):
    """--role 등 요청 인자가 규칙에 맞지 않음. CLI 종료 코드 2."""


def _load_state_module():
    # python3 -I는 스크립트 디렉터리를 sys.path에 넣지 않으므로 같은 디렉터리의 파일을 경로로 불러온다.
    path = Path(__file__).resolve().with_name("fix_state.py")
    spec = importlib.util.spec_from_file_location("cce_fix_state", str(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fix_state = _load_state_module()


def sql_literal(value):
    if not isinstance(value, str) or "\x00" in value:
        raise FixError("SQL 문자열 값이 올바르지 않습니다.")
    return "'" + value.replace("'", "''") + "'"


def sql_identifier(name):
    """PostgreSQL quote_ident와 같은 방식으로 식별자를 항상 큰따옴표로 감싼다."""
    if (not isinstance(name, str) or not name or len(name.encode("utf-8")) > 63
            or any(ord(char) < 32 for char in name)):
        raise FixError("PostgreSQL 역할 이름이 올바르지 않습니다: {!r}".format(name))
    return '"' + name.replace('"', '""') + '"'


def normalized(value):
    """check 스크립트와 같은 비교 규칙: 앞뒤 공백 제거, 소문자."""
    return None if value is None else str(value).strip().lower()


def same(left, right):
    return normalized(left) == normalized(right)


def policy_value(name, value):
    """기준값을 ALTER SYSTEM에 넘길 문자열로 바꾼다. JSON 불리언은 on/off.

    문자열은 그대로 쓴다(log_line_prefix 끝 공백 등). 공백·대소문자 정규화는 비교할 때만 한다.
    """
    if isinstance(value, bool):
        return "on" if value else "off"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str) and value.strip() and not any(ord(char) < 32 for char in value):
        return value
    raise FixError("기준값 {}의 값은 비어 있지 않은 문자열, 숫자 또는 불리언이어야 합니다.".format(name))


def unit_scale(unit):
    """pg_settings.unit(예: ms, min, kB, 8kB)을 (단위 표, 기본 크기)로 바꾼다."""
    match = re.fullmatch(r"(\d*)([A-Za-z]+)", unit or "")
    if match:
        multiple = int(match.group(1) or 1)
        for table in (MEMORY_UNITS, TIME_UNITS):
            if match.group(2) in table:
                return table, multiple * table[match.group(2)]
    raise FixError("해석할 수 없는 설정 단위입니다: {!r}".format(unit))


def to_base(value, unit, vartype):
    """기준값 문자열을 pg_settings.setting과 같은 기본 단위 숫자로 바꾼다(PostgreSQL 단위 규칙)."""
    match = NUMBER.fullmatch(str(value).strip())
    if not match:
        raise FixError("숫자 설정값 형식이 아닙니다: {!r}".format(value))
    number, token = float(match.group(1)), match.group(2)
    if token:
        if not unit:
            raise FixError("단위가 없는 설정에 단위를 쓸 수 없습니다: {!r}".format(value))
        table, base = unit_scale(unit)
        if token not in table:
            raise FixError("단위 {}는 이 설정(단위 {})에 쓸 수 없습니다: {!r}".format(token, unit, value))
        number = number * table[token] / base
    return float(round(number)) if vartype == "integer" else number


def matches(current, target):
    """현재 설정이 기준값과 같은 값인지. 숫자는 pg_settings.setting과 unit으로, 불리언은 on/off로 비교한다."""
    vartype = current.get("vartype")
    if vartype in NUMERIC:
        actual = float(current["raw"])
        return abs(to_base(target, current.get("unit"), vartype) - actual) <= 1e-9 * max(1.0, abs(actual))
    if vartype == "bool":
        return BOOL_WORDS.get(normalized(target)) == normalized(current["raw"])
    return same(current["value"], target)


def needs_consent(name, target, current):
    if normalized(target) in CONSENT_VALUES.get(name, set()):
        return True
    if name in CONSENT_UNLESS_DISABLED:
        return to_base(target, current.get("unit"), current.get("vartype") or "integer") != -1
    return False


def setting_name(name):
    if not isinstance(name, str) or not SETTING_NAME.fullmatch(name):
        raise FixError("설정 이름 형식이 올바르지 않습니다: {!r}".format(name))
    return name


def _stderr_tail(stderr):
    """stderr에서 오류 표시가 있는 마지막 줄을, 없으면 비어 있지 않은 마지막 줄을 공백을 정리해 돌려준다.

    psql은 오류 뒤에 LINE 1, ^, 접속 안내 같은 줄을 덧붙인다. 내용이 없으면 빈 문자열.
    """
    lines = [" ".join(line.split()) for line in (stderr or "").splitlines() if line.strip()]
    marked = [line for line in lines if any(marker in line for marker in STDERR_MARKERS)]
    return (marked or lines or [""])[-1][:STDERR_LIMIT]


def _command(args, timeout):
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise FixError("{} 실행에 실패했습니다: {}".format(args[0], exc)) from None
    if result.returncode:
        detail = _stderr_tail(result.stderr)
        raise FixError("{} 실행 결과를 확인하지 못했습니다.".format(args[0]) + (" 오류: " + detail if detail else ""))
    return result.stdout


class PostgreSQL:
    """실행 중인 로컬 클러스터 하나에 소켓으로 접속한다."""

    def __init__(self):
        self._checked = False

    def _ensure_single_cluster(self):
        if self._checked:
            return
        units = _command(["systemctl", "list-units", "--state=active", "--plain", "--no-legend",
                          "postgresql*.service", "patroni*.service"], 5)
        active = {line.split()[0] for line in units.splitlines() if line.split()}
        clusters = {unit for unit in active if unit != "postgresql.service" and UNIT.fullmatch(unit)}
        if len(clusters) > 1 or not (clusters or "postgresql.service" in active):
            raise FixError("조치할 PostgreSQL 가동 클러스터를 하나로 특정하지 못했습니다.")
        self._checked = True

    def run(self, sql, write=False):
        self._ensure_single_cluster()
        options = "-c statement_timeout=5000 -c search_path=pg_catalog"
        if not write:
            options = "-c default_transaction_read_only=on " + options
        return _command(["runuser", "-u", "postgres", "--", "env", "-i", "PATH=/usr/bin:/bin",
                         "PGCONNECT_TIMEOUT=2", "PGOPTIONS=" + options,
                         "psql", "-XwqAt", "-h", SOCKET_DIR, "-p", PORT, "-U", "postgres",
                         "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", sql], 15).strip()

    def run_json(self, sql):
        output = self.run(sql)
        try:
            return json.loads(output)
        except ValueError:
            raise FixError("PostgreSQL 조회 결과를 해석하지 못했습니다.") from None

    def node(self):
        data = self.run_json(
            "SELECT json_build_object('recovery', pg_is_in_recovery(),"
            " 'system_identifier', (SELECT system_identifier::text FROM pg_control_system()))::text")
        return {"role": "standby" if data["recovery"] else "primary",
                "system_identifier": data["system_identifier"]}

    def setting(self, name):
        """현재 적용값, postgresql.auto.conf 값(없으면 None), context."""
        literal = sql_literal(setting_name(name))
        data = self.run_json(
            "SELECT json_build_object("
            " 'exists', EXISTS (SELECT 1 FROM pg_settings WHERE name = " + literal + "),"
            " 'value', current_setting(" + literal + ", true),"
            " 'context', (SELECT context FROM pg_settings WHERE name = " + literal + "),"
            " 'pending_restart', (SELECT pending_restart FROM pg_settings WHERE name = " + literal + "),"
            " 'raw', (SELECT setting FROM pg_settings WHERE name = " + literal + "),"
            " 'unit', (SELECT unit FROM pg_settings WHERE name = " + literal + "),"
            " 'vartype', (SELECT vartype FROM pg_settings WHERE name = " + literal + "),"
            " 'auto', (SELECT setting FROM pg_file_settings"
            "          WHERE name = " + literal + " AND error IS NULL"
            "            AND sourcefile = current_setting('data_directory') || '/postgresql.auto.conf'"
            "          ORDER BY seqno DESC LIMIT 1))::text")
        if not data["exists"]:
            raise SettingMissing("PostgreSQL 설정을 찾지 못했습니다: {}".format(name))
        return {"value": data["value"], "auto": data["auto"], "context": data["context"],
                "pending_restart": bool(data["pending_restart"]), "raw": data["raw"],
                "unit": data["unit"], "vartype": data["vartype"]}

    def alter_system(self, name, value):
        """value가 None이면 RESET한다. ALTER SYSTEM은 트랜잭션 밖에서 단독으로 실행해야 한다."""
        name = setting_name(name)
        if value is None:
            self.run("ALTER SYSTEM RESET " + name, write=True)
        else:
            self.run("ALTER SYSTEM SET " + name + " = " + sql_literal(value), write=True)

    def reload(self):
        if self.run("SELECT pg_reload_conf()", write=True) != "t":
            raise FixError("PostgreSQL reload 요청이 거부되었습니다.")

    def lines(self, sql):
        output = self.run(sql)
        return [line for line in output.splitlines() if line]

    def roles(self):
        """pg_로 시작하지 않는 모든 역할. valid_until은 UTC 문자열, 'infinity' 또는 None."""
        return self.run_json(ROLES_SQL)

    def alter_role(self, name, attribute, value):
        identifier = sql_identifier(name)
        if attribute == "rolcanlogin":
            if not isinstance(value, bool):
                raise FixError("rolcanlogin 값은 불리언이어야 합니다.")
            self.run("ALTER ROLE " + identifier + (" LOGIN" if value else " NOLOGIN"), write=True)
        elif attribute == "rolvaliduntil":
            # NULL로 되돌리는 ALTER ROLE 구문은 없어 'infinity'를 쓴다. check는 둘 다 만료 없음으로 본다.
            self.run("ALTER ROLE " + identifier + " VALID UNTIL " + sql_literal(value or "infinity"), write=True)
        else:
            raise FixError("지원하지 않는 역할 속성입니다: {}".format(attribute))

    def expiry_after(self, days):
        return self.run("SELECT " + UTC_TEXT.format("(now() + make_interval(days => {}))".format(int(days))))

    def preload_libraries(self):
        return {item.strip() for item in self.run("SELECT current_setting('shared_preload_libraries')").split(",")
                if item.strip()}


UTC_TEXT = "to_char({0} AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS.US') || '+00'"
ROLES_SQL = """
SELECT COALESCE(json_agg(json_build_object(
    'name', r.rolname, 'oid', r.oid::text, 'login', r.rolcanlogin,
    'superuser', r.rolsuper, 'replication', r.rolreplication, 'password', r.rolpassword IS NOT NULL,
    'valid_until', CASE WHEN r.rolvaliduntil IS NULL THEN NULL
                        WHEN NOT isfinite(r.rolvaliduntil) THEN 'infinity'
                        ELSE """ + UTC_TEXT.format("r.rolvaliduntil") + """ END,
    'days', CASE WHEN r.rolvaliduntil IS NULL OR NOT isfinite(r.rolvaliduntil) THEN NULL
                 ELSE ceil(extract(epoch FROM r.rolvaliduntil - CURRENT_TIMESTAMP) / 86400) END,
    'sessions', (SELECT count(*) FROM pg_stat_activity a
                 WHERE a.usesysid = r.oid AND a.backend_type = 'client backend'))
    ORDER BY r.rolname), '[]')::text
FROM pg_authid r WHERE r.rolname !~ '^pg_'
"""


def local_identity():
    identity = {"hostname": socket.gethostname(), "machine_id": None}
    try:
        identity["machine_id"] = Path("/etc/machine-id").read_text().strip() or None
    except OSError:
        pass
    return identity


def wait_setting(db, name, expected, sleep=time.sleep):
    """reload는 비동기라 새 접속에서 값이 바뀔 때까지 잠시 기다린다."""
    current = None
    for _ in range(RELOAD_TRIES):
        current = db.setting(name)
        if matches(current, expected):
            return current
        sleep(RELOAD_WAIT)
    raise FixError("reload 후에도 {}가 {!r}입니다(기대값 {!r}). 기동 인자나 다른 설정이 우선하는지 확인하세요."
                   .format(name, current["value"] if current else None, expected))


# 기준값과 계획 ------------------------------------------------------------------

def baseline(code, key, environ=None):
    """check와 같은 ALBATROSS_CCE_BASELINE에서 항목의 값을 읽는다. 없으면 None."""
    raw = (os.environ if environ is None else environ).get("ALBATROSS_CCE_BASELINE") or "{}"
    try:
        data = json.loads(raw)
    except ValueError:
        raise FixError("ALBATROSS_CCE_BASELINE이 올바른 JSON이 아닙니다.") from None
    section = data.get(code) if isinstance(data, dict) else None
    return section.get(key) if isinstance(section, dict) else None


def plan_settings(db, code, key, required):
    """기준값에 명시한 설정마다 처리 방식을 정한다. 기본값은 스스로 정하지 않는다.

    status: ok(이미 같음) | set(ALTER SYSTEM + reload) | restart(재시작 필요, 바꾸지 않음) | missing(설정 없음)
    notation: 숫자·불리언 설정에서 기준값 표기가 SHOW 표시값과 다를 수 있음. check는 표시값을 문자열로 비교한다.
    """
    if required is None:
        raise BaselineMissing("기준값 {}.{}가 지정되지 않아 조치하지 않습니다.".format(code, key))
    if not isinstance(required, dict):
        raise FixError("기준값 {}.{}는 '설정 이름: 값' 형식이어야 합니다.".format(code, key))
    rows = []
    for name in sorted(required):
        setting_name(name)
        target = policy_value(name, required[name])
        row = {"name": name, "target": target, "current": None, "context": "-",
               "pending_restart": False, "consent": False, "notation": False}
        try:
            current = db.setting(name)
        except SettingMissing:
            row["status"] = "missing"
            rows.append(row)
            continue
        row.update(current=current["value"], context=current["context"],
                   pending_restart=current["pending_restart"])
        if matches(current, target):
            row["status"] = "ok"
            row["notation"] = not same(current["value"], target)
        elif current["context"] in RELOADABLE:
            row["status"] = "set"
            row["consent"] = needs_consent(name, target, current)
            row["notation"] = current.get("vartype") in NUMERIC | {"bool"}
        else:
            row["status"] = "restart"
        rows.append(row)
    return rows


def plan_line(row):
    def text(value):
        value = "-" if value is None or value == "" else str(value)
        return value.replace("\t", " ").replace("\n", " ")
    return "\t".join([row["name"], text(row["current"]), text(row["target"]), text(row["context"]),
                      "true" if row["pending_restart"] else "false", row["status"],
                      "true" if row["consent"] else "false", "true" if row["notation"] else "false"])


# D-14 파일 권한 계획 -------------------------------------------------------------

FILE_MASK = 0o640
HISTORY_MASK = 0o600
DATA_DIR_MASK = 0o700
PATHS_SQL = """
SELECT json_build_object(
    'config', current_setting('config_file'),
    'hba', current_setting('hba_file'),
    'ident', current_setting('ident_file'),
    'included', coalesce((SELECT json_agg(DISTINCT sourcefile)
                          FROM pg_file_settings WHERE sourcefile IS NOT NULL), '[]'),
    'config_error', EXISTS (SELECT 1 FROM pg_file_settings WHERE error IS NOT NULL),
    'data', current_setting('data_directory'),
    'log_dir', current_setting('log_directory'),
    'collector', current_setting('logging_collector'))::text
"""


def _inside(path, root):
    real, base = os.path.realpath(str(path)), os.path.realpath(str(root))
    return real == base or real.startswith(base.rstrip("/") + "/")


def file_row(path, kind, mask, owners, data_dir=None):
    """경로 하나의 처리 방식. status: change | ok | manual | missing. 권한 비트만 줄이고 소유자는 바꾸지 않는다."""
    row = {"path": str(path), "kind": kind, "uid": None, "mode": None, "new_mode": None,
           "status": "manual", "reason": None}
    if any(ord(char) < 32 for char in str(path)):
        row["reason"] = "경로에 제어 문자가 있습니다"
        return row
    if not path.is_absolute():
        row["reason"] = "절대 경로가 아닙니다"
        return row
    try:
        info = path.lstat()
    except FileNotFoundError:
        row.update(status="missing", reason="파일이 없습니다")
        return row
    row.update(uid=info.st_uid, mode=stat.S_IMODE(info.st_mode))
    if stat.S_ISLNK(info.st_mode):
        row["reason"] = "심볼릭 링크라 건드리지 않습니다"
    elif kind == "dir" and not stat.S_ISDIR(info.st_mode):
        row["reason"] = "디렉터리가 아닙니다"
    elif kind == "file" and not stat.S_ISREG(info.st_mode):
        row["reason"] = "일반 파일이 아닙니다"
    elif kind == "file" and info.st_nlink != 1:
        row["reason"] = "하드링크가 {}개라 건드리지 않습니다".format(info.st_nlink)
    elif path.parent.resolve() != path.parent:
        row["reason"] = "상위 경로에 심볼릭 링크가 있습니다"
    elif data_dir is not None and not _inside(path, data_dir):
        row["reason"] = "data_directory 밖의 경로라 건드리지 않습니다"
    elif info.st_uid not in owners:
        row["reason"] = "소유자 UID {}가 root·postgres가 아니라 바꾸지 않습니다".format(info.st_uid)
    else:
        row["new_mode"] = row["mode"] & mask
        row["status"] = "change" if row["new_mode"] != row["mode"] else "ok"
    return row


def plan_files(info, postgres_uid, postgres_home):
    """check/D-14.sh와 같은 경로를 대상으로 한다. 설정·로그 파일은 data_directory 안에 있어야 한다.

    .psql_history는 postgres 홈 디렉터리의 파일이라 data_directory 조건을 적용하지 않는다.
    """
    owners = {0, postgres_uid}
    data_dir = Path(info["data"])
    rows, seen = [], set()

    def add(path, kind, mask, inside):
        if str(path) in seen:
            return
        seen.add(str(path))
        rows.append(file_row(path, kind, mask, owners, data_dir if inside else None))

    add(data_dir, "dir", DATA_DIR_MASK, False)
    for name in [info["config"], info["hba"], info["ident"]] + sorted(info["included"]):
        add(Path(name), "file", FILE_MASK, True)
    if info["collector"] == "on":
        log_dir = data_dir / info["log_dir"]
        if log_dir.is_symlink() or not log_dir.is_dir() or not _inside(log_dir, data_dir):
            rows.append({"path": str(log_dir), "kind": "dir", "uid": None, "mode": None, "new_mode": None,
                         "status": "manual",
                         "reason": "로그 디렉터리가 data_directory 안의 일반 디렉터리가 아니라 로그 파일을 건드리지 않습니다"})
        else:
            for entry in sorted(log_dir.iterdir()):
                if entry.is_symlink() or entry.is_file():
                    add(entry, "file", FILE_MASK, True)
    history = Path(postgres_home, ".psql_history")
    if os.path.lexists(str(history)):
        add(history, "file", HISTORY_MASK, False)
    return rows


def file_line(row):
    def octal(value):
        return "-" if value is None else "{:04o}".format(value)
    path = "".join(" " if ord(char) < 32 else char for char in row["path"])
    return "\t".join([row["status"], row["kind"], path, "-" if row["uid"] is None else str(row["uid"]),
                      octal(row["mode"]), octal(row["new_mode"]), row["reason"] or "-"])


# D-02·D-03 역할 계획 ------------------------------------------------------------

def protected_reason(role):
    """항상 제외하는 역할: 이름이 postgres, rolsuper, rolreplication."""
    reasons = []
    if role["name"] == "postgres":
        reasons.append("기본 관리 역할 postgres")
    if role.get("superuser"):
        reasons.append("rolsuper")
    if role.get("replication"):
        reasons.append("rolreplication")
    if any(ord(char) < 32 for char in role["name"]):
        reasons.append("이름에 제어 문자")
    return ", ".join(reasons)


def role_names(value, label):
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise FixError("기준값 {}는 역할 이름 목록이어야 합니다.".format(label))
    return set(value)


def plan_lock(roles, allowed, requested):
    """D-02. rows: kind(target|skipped|in_use|protected|allowed), name, sessions, reason.

    접속 세션이 있는 역할은 --role로 이름을 직접 지정한 경우에만 target이다. 기준값 예시의 앱 계정 이름이
    실제 배포(albatross_app)와 달라도 사용 중인 앱 계정을 일괄 적용으로 잠그지 않기 위해서다.
    """
    allowed = role_names(allowed, "D-02.allowed_roles")
    if allowed is None:
        raise BaselineMissing("기준값 D-02.allowed_roles가 지정되지 않아 조치하지 않습니다.")
    rows, candidates = [], []
    for role in roles:
        if not role["login"]:
            continue
        reason = protected_reason(role)
        if reason:
            rows.append({"kind": "protected", "role": role, "reason": reason})
        elif role["name"] in allowed:
            rows.append({"kind": "allowed", "role": role, "reason": "허용 목록"})
        else:
            candidates.append(role)
    names = {role["name"] for role in candidates}
    outside = set(requested) - names
    if outside:
        raise InvalidRequest("--role {}은(는) 잠금 대상이 아닙니다(허용·보호·로그인 불가·없는 역할). 대상: {}"
                             .format(", ".join(sorted(outside)), ", ".join(sorted(names)) or "없음"))
    for role in candidates:
        if role["name"] not in requested and role.get("sessions"):
            rows.append({"kind": "in_use", "role": role, "reason": "현재 접속 세션 {}개".format(role["sessions"])})
        elif requested and role["name"] not in requested:
            rows.append({"kind": "skipped", "role": role, "reason": "--role로 지정하지 않음"})
        else:
            rows.append({"kind": "target", "role": role, "reason": "허용 목록 밖"})
    return rows


def max_password_days(section):
    days = section.get("max_password_days")
    if days is None:
        raise BaselineMissing("기준값 D-03.max_password_days가 지정되지 않아 조치하지 않습니다.")
    if isinstance(days, bool) or not isinstance(days, int) or days <= 0:
        raise FixError("기준값 D-03.max_password_days는 양의 정수여야 합니다.")
    return days


def plan_expiry(roles, section, requested):
    """D-03. 기준값 expiry_roles와 --role로 명시한 역할만. rows: kind, role, reason.

    kind: target(만료일 설정) | ok(기간 안 만료일) | expired(이미 만료, 다시 열지 않음) | protected |
          nologin | no_password | missing
    """
    days = max_password_days(section)
    listed = role_names(section.get("expiry_roles"), "D-03.expiry_roles") or set()
    names = listed | set(requested)
    if not names:
        raise BaselineMissing("기준값 D-03.expiry_roles나 --role로 지정한 역할이 없어 아무것도 바꾸지 않습니다.")
    by_name = {role["name"]: role for role in roles}
    unknown = set(requested) - set(by_name)
    if unknown:
        raise InvalidRequest("--role {}은(는) 없는 역할입니다.".format(", ".join(sorted(unknown))))
    rows = []
    for name in sorted(names):
        role = by_name.get(name)
        if role is None:
            rows.append({"kind": "missing", "role": {"name": name, "valid_until": None, "days": None,
                                                    "sessions": 0}, "reason": "역할이 없습니다"})
            continue
        reason = protected_reason(role)
        if reason:
            rows.append({"kind": "protected", "role": role, "reason": reason})
        elif not role["login"]:
            rows.append({"kind": "nologin", "role": role, "reason": "로그인할 수 없는 역할"})
        elif not role["password"]:
            rows.append({"kind": "no_password", "role": role, "reason": "저장된 비밀번호가 없어 만료일이 적용되지 않습니다"})
        elif role["days"] is None or role["days"] > days:
            rows.append({"kind": "target", "role": role, "reason": "만료일 없음" if role["days"] is None
                         else "만료까지 {}일, 기준 {}일 초과".format(role["days"], days)})
        elif role["days"] <= 0:
            rows.append({"kind": "expired", "role": role, "reason": "이미 만료되어 다시 열지 않습니다"})
        else:
            rows.append({"kind": "ok", "role": role, "reason": "만료까지 {}일".format(role["days"])})
    return rows


def role_line(row):
    role = row["role"]

    def text(value):
        value = "-" if value is None or value == "" else str(value)
        return "".join(" " if ord(char) < 32 else char for char in value)
    return "\t".join([row["kind"], text(role["name"]), text(role.get("sessions")), text(role.get("valid_until")),
                      text(role.get("days")), text(row["reason"])])


# manifest 조작 ------------------------------------------------------------------

def pg_section(data):
    section = data.setdefault("pg", {})
    section.setdefault("settings", [])
    section.setdefault("roles", [])
    return section


def begin(root, code, db, identity):
    data = fix_state.load(root, code)
    node = dict(identity)
    node.update(db.node())
    pg_section(data)["node"] = node
    fix_state.save(root, data)
    return node


def apply_setting(root, code, db, name, value, sleep=time.sleep):
    name = setting_name(name)
    before = db.setting(name)
    if before["context"] not in RELOADABLE:
        raise FixError("{}는 재시작이 필요한 설정(context={})이라 자동으로 바꾸지 않습니다."
                       .format(name, before["context"]))
    data = fix_state.load(root, code)
    section = pg_section(data)
    if "node" not in section:
        raise FixError("백업에 노드 정보가 없습니다.")
    if any(item["name"] == name for item in section["settings"]):
        raise FixError("같은 설정을 한 백업에서 두 번 바꿀 수 없습니다: {}".format(name))
    # 실행 전에 기록한다. 중간에 실패해도 자동 복구가 이 기록으로 되돌린다.
    section["settings"].append({"name": name, "value": value, "auto_before": before["auto"],
                                "value_before": before["value"]})
    fix_state.save(root, data)
    db.alter_system(name, value)
    db.reload()
    wait_setting(db, name, value, sleep)


def find_role(db, name):
    for role in db.roles():
        if role["name"] == name:
            return role
    return None


ROLE_VALUE = {"rolcanlogin": "login", "rolvaliduntil": "valid_until"}


def apply_role(root, code, db, name, attribute, value):
    """역할 속성 하나를 바꾸고 이름, OID, 변경 전·후 값을 기록한다(D-02 rolcanlogin, D-03 rolvaliduntil)."""
    if attribute not in ROLE_VALUE:
        raise FixError("지원하지 않는 역할 속성입니다: {}".format(attribute))
    role = find_role(db, name)
    if role is None:
        raise FixError("역할을 찾지 못했습니다: {}".format(name))
    if protected_reason(role):
        raise FixError("보호 역할은 바꾸지 않습니다: {} ({})".format(name, protected_reason(role)))
    data = fix_state.load(root, code)
    section = pg_section(data)
    if "node" not in section or section["node"].get("role") != "primary":
        raise FixError("역할 변경은 primary에서만 합니다.")
    if any(item["name"] == name and item["attribute"] == attribute for item in section["roles"]):
        raise FixError("같은 역할 속성을 한 백업에서 두 번 바꿀 수 없습니다: {}".format(name))
    item = {"name": name, "oid": role["oid"], "attribute": attribute,
            "before": role[ROLE_VALUE[attribute]], "planned": value}
    section["roles"].append(item)
    fix_state.save(root, data)
    db.alter_role(name, attribute, value)
    changed = find_role(db, name)
    if changed is None or changed["oid"] != role["oid"]:
        raise FixError("변경 중 역할이 바뀌었습니다: {}".format(name))
    item["after"] = changed[ROLE_VALUE[attribute]]
    fix_state.save(root, data)
    if item["after"] != value:
        raise FixError("{}의 {}가 계획한 값({!r})으로 바뀌지 않았습니다({!r}).".format(
            name, attribute, value, item["after"]))
    return item


def check_role_record(db, item, field="after"):
    role = find_role(db, item["name"])
    if role is None:
        raise FixError("역할 {}이(가) 없어 롤백하지 않습니다.".format(item["name"]))
    if role["oid"] != item["oid"]:
        raise FixError("역할 {}의 OID가 백업({})과 달라({}) 롤백하지 않습니다. 역할이 지워졌다 다시 만들어졌습니다."
                       .format(item["name"], item["oid"], role["oid"]))
    if field and role[ROLE_VALUE[item["attribute"]]] != item.get(field):
        raise FixError("적용 이후 역할 {}의 {}가 바뀌어 롤백하지 않습니다.".format(item["name"], item["attribute"]))


def verify(root, code, db):
    """계획한 설정이 지금도 적용돼 있는지 확인한다."""
    data = fix_state.load(root, code)
    problems = []
    for item in pg_section(data)["settings"]:
        current = db.setting(item["name"])
        if not same(current["auto"], item["value"]) or not matches(current, item["value"]):
            problems.append("{}={!r}(postgresql.auto.conf {!r})".format(item["name"], current["value"], current["auto"]))
    if problems:
        raise FixError("적용한 설정이 유지되지 않았습니다: " + ", ".join(problems))
    for item in pg_section(data)["roles"]:
        if "after" not in item:
            raise FixError("적용이 끝나지 않은 역할 기록입니다: {}".format(item["name"]))
        check_role_record(db, item)


def seal(root, code, db):
    data = fix_state.load(root, code)
    for item in pg_section(data)["settings"]:
        current = db.setting(item["name"])
        item["auto_after"], item["value_after"] = current["auto"], current["value"]
    fix_state.save(root, data)


def validate(root, code, db, identity):
    """명시적 롤백 전에 노드와 현재 값을 확인한다."""
    data = fix_state.load(root, code)
    section = pg_section(data)
    recorded = section.get("node")
    if not recorded:
        raise FixError("백업에 노드 정보가 없습니다.")
    current = dict(identity)
    current.update(db.node())
    if current["system_identifier"] != recorded["system_identifier"]:
        raise FixError("백업한 클러스터와 다른 PostgreSQL 클러스터입니다.")
    # ALTER SYSTEM 설정과 파일 권한은 노드마다 다르므로 백업한 노드에서만 롤백한다.
    if section["settings"] or data.get("files"):
        same_host = current["hostname"] == recorded["hostname"]
        if recorded.get("machine_id") and current.get("machine_id"):
            same_host = same_host and current["machine_id"] == recorded["machine_id"]
        if not same_host:
            raise FixError("ALTER SYSTEM 설정과 파일 권한은 노드마다 다르므로 백업한 노드({})에서만 롤백할 수 있습니다."
                           .format(recorded["hostname"]))
    if section["roles"] and current["role"] != "primary":
        raise FixError("역할 변경은 현재 primary에서만 롤백할 수 있습니다.")
    for item in section["settings"]:
        if "value_after" not in item:
            raise FixError("적용이 완료되지 않은 설정 기록입니다: {}".format(item["name"]))
        now = db.setting(item["name"])
        if now["auto"] != item["auto_after"] or now["value"] != item["value_after"]:
            raise FixError("적용 이후 설정이 바뀌어 롤백하지 않습니다: {}".format(item["name"]))
    for item in section["roles"]:
        if "after" not in item:
            raise FixError("적용이 끝나지 않은 역할 기록입니다: {}".format(item["name"]))
        check_role_record(db, item)


def restore(root, code, db, sleep=time.sleep):
    data = fix_state.load(root, code)
    problems = []
    for item in reversed(pg_section(data)["settings"]):
        try:
            db.alter_system(item["name"], item["auto_before"])
            db.reload()
            wait_setting(db, item["name"], item["value_before"], sleep)
        except FixError as exc:
            problems.append(str(exc))
    for item in reversed(pg_section(data)["roles"]):
        try:
            # OID가 다르면 다른 역할이므로 되돌리지 않는다. 값 확인은 하지 않는다(자동 복구는 적용 중 실패도 다룬다).
            check_role_record(db, item, field=None)
            db.alter_role(item["name"], item["attribute"], item["before"])
        except FixError as exc:
            problems.append(str(exc))
    if problems:
        raise FixError("복구 실패: " + " / ".join(problems))


# CLI ---------------------------------------------------------------------------

def main(argv):
    action, *args = argv
    db = PostgreSQL()
    if action == "node":
        node = local_identity()
        node.update(db.node())
        print("\t".join([node["role"], node["system_identifier"], node["hostname"]]))
        return 0
    if action == "setting":
        current = db.setting(args[0])
        print("\t".join([current["value"] or "", current["auto"] if current["auto"] is not None else "-",
                         current["context"], "true" if current["pending_restart"] else "false"]))
        return 0
    if action == "lines":
        for line in db.lines(args[0]):
            print(line)
        return 0
    if action == "plan-files":
        info = db.run_json(PATHS_SQL)
        try:
            postgres = pwd.getpwnam("postgres")
        except KeyError:
            raise FixError("postgres 운영체제 계정을 확인하지 못했습니다.") from None
        if info["config_error"]:
            print("\t".join(["note", "-", "-", "-", "-", "-",
                             "pg_file_settings에 오류가 있는 설정 파일이 있어 점검이 판정을 보류할 수 있습니다"]))
        for row in plan_files(info, postgres.pw_uid, postgres.pw_dir):
            print(file_line(row))
        return 0
    if action in {"plan-lock", "plan-expiry"}:
        requested = set(args[1:]) if args[:1] == ["--"] else set(args)
        for name in requested:
            sql_identifier(name)
        roles = db.roles()
        if action == "plan-lock":
            rows = plan_lock(roles, baseline("D-02", "allowed_roles"), requested)
        else:
            raw = (os.environ.get("ALBATROSS_CCE_BASELINE") or "{}")
            try:
                data = json.loads(raw)
            except ValueError:
                raise FixError("ALBATROSS_CCE_BASELINE이 올바른 JSON이 아닙니다.") from None
            section = data.get("D-03") if isinstance(data, dict) else None
            section = section if isinstance(section, dict) else {}
            rows = plan_expiry(roles, section, requested)
            complexity = section.get("complexity")
            if complexity == "passwordcheck" and "passwordcheck" not in db.preload_libraries():
                rows.append({"kind": "note", "role": {"name": "-"},
                             "reason": "복잡도 정책 passwordcheck가 shared_preload_libraries에 없습니다. "
                                       "DCS에 추가하고 재시작해야 하므로 자동으로 바꾸지 않습니다"})
            elif complexity == "external":
                rows.append({"kind": "note", "role": {"name": "-"},
                             "reason": "복잡도 정책 external: 비밀번호 방식(md5·scram-sha-256·password) 원격 규칙을 "
                                       "외부 인증으로 바꾸는 일은 pg_hba(Patroni) 수동 조치입니다"})
        for row in rows:
            print(role_line(row))
        return 0
    if action == "plan-settings":
        code, key = args
        for row in plan_settings(db, code, key, baseline(code, key)):
            print(plan_line(row))
        return 0
    root, code = Path(args[0]), args[1]
    fix_state.private(root)
    if action == "begin":
        begin(root, code, db, local_identity())
    elif action == "set":
        apply_setting(root, code, db, args[2], args[3])
    elif action == "lock":
        apply_role(root, code, db, args[2], "rolcanlogin", False)
    elif action == "expire":
        days = max_password_days({"max_password_days": baseline("D-03", "max_password_days")})
        apply_role(root, code, db, args[2], "rolvaliduntil", db.expiry_after(days))
    elif action == "verify":
        verify(root, code, db)
    elif action == "seal":
        seal(root, code, db)
    elif action == "validate":
        validate(root, code, db, local_identity())
    elif action == "restore":
        restore(root, code, db)
    else:
        raise FixError("지원하지 않는 작업입니다: {}".format(action))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except BaselineMissing as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    except InvalidRequest as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(4)
    except (FixError, OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(3)
