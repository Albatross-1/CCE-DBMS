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
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

SOCKET_DIR = "/var/run/postgresql"
PORT = "5432"
UNIT = re.compile(r"(?:postgresql(?:-[0-9]+|@[\w.-]*)?|patroni(?:@[\w.-]*)?)\.service")
SETTING_NAME = re.compile(r"[a-z_][a-z0-9_.]{0,62}")
# reload로 바뀌는 설정만 다룬다. postmaster 설정은 재시작이 필요해 자동 조치하지 않는다.
RELOADABLE = {"sighup", "superuser", "user"}
RELOAD_WAIT = 0.5
RELOAD_TRIES = 20


class FixError(Exception):
    pass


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


def setting_name(name):
    if not isinstance(name, str) or not SETTING_NAME.fullmatch(name):
        raise FixError("설정 이름 형식이 올바르지 않습니다: {!r}".format(name))
    return name


def _command(args, timeout):
    try:
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise FixError("{} 실행에 실패했습니다: {}".format(args[0], exc)) from None
    if result.returncode:
        raise FixError("{} 실행 결과를 확인하지 못했습니다.".format(args[0]))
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
            " 'auto', (SELECT setting FROM pg_file_settings"
            "          WHERE name = " + literal + " AND error IS NULL"
            "            AND sourcefile = current_setting('data_directory') || '/postgresql.auto.conf'"
            "          ORDER BY seqno DESC LIMIT 1))::text")
        if not data["exists"]:
            raise FixError("PostgreSQL 설정을 찾지 못했습니다: {}".format(name))
        return {"value": data["value"], "auto": data["auto"], "context": data["context"],
                "pending_restart": bool(data["pending_restart"])}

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
        if current["value"] == expected:
            return current
        sleep(RELOAD_WAIT)
    raise FixError("reload 후에도 {}가 {!r}입니다(기대값 {!r}). 기동 인자나 다른 설정이 우선하는지 확인하세요."
                   .format(name, current["value"] if current else None, expected))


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


def verify(root, code, db):
    """계획한 설정이 지금도 적용돼 있는지 확인한다."""
    data = fix_state.load(root, code)
    problems = []
    for item in pg_section(data)["settings"]:
        current = db.setting(item["name"])
        if current["auto"] != item["value"] or current["value"] != item["value"]:
            problems.append("{}={!r}(postgresql.auto.conf {!r})".format(item["name"], current["value"], current["auto"]))
    if problems:
        raise FixError("적용한 설정이 유지되지 않았습니다: " + ", ".join(problems))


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
    if section["settings"]:
        same_host = current["hostname"] == recorded["hostname"]
        if recorded.get("machine_id") and current.get("machine_id"):
            same_host = same_host and current["machine_id"] == recorded["machine_id"]
        if not same_host:
            raise FixError("ALTER SYSTEM 설정은 노드마다 저장되므로 백업한 노드({})에서만 롤백할 수 있습니다."
                           .format(recorded["hostname"]))
    if section["roles"] and current["role"] != "primary":
        raise FixError("역할 변경은 현재 primary에서만 롤백할 수 있습니다.")
    for item in section["settings"]:
        if "value_after" not in item:
            raise FixError("적용이 완료되지 않은 설정 기록입니다: {}".format(item["name"]))
        now = db.setting(item["name"])
        if now["auto"] != item["auto_after"] or now["value"] != item["value_after"]:
            raise FixError("적용 이후 설정이 바뀌어 롤백하지 않습니다: {}".format(item["name"]))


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
    if problems:
        raise FixError("설정 복구 실패: " + " / ".join(problems))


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
    root, code = Path(args[0]), args[1]
    fix_state.private(root)
    if action == "begin":
        begin(root, code, db, local_identity())
    elif action == "set":
        apply_setting(root, code, db, args[2], args[3])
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
    except (FixError, OSError, ValueError, KeyError, IndexError, TypeError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(3)
