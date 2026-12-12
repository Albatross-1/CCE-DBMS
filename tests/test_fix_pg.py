"""fix_pg.py와 fix_state.py의 백업·롤백 규칙을 가짜 PostgreSQL로 확인한다 (DB 접속 없음)."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location("test_" + name, str(ROOT / "fix" / (name + ".py")))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fix_pg = load("fix_pg")
fix_state = fix_pg.fix_state
CODE = "D-08"
HOST = {"hostname": "db-a", "machine_id": "m-a"}


class FakePostgreSQL:
    """postgresql.conf(또는 Patroni DCS) 값, postgresql.auto.conf, 기동 인자의 우선순위를 흉내 낸다."""

    CONTEXT = {"password_encryption": "user", "log_connections": "superuser-backend",
               "logging_collector": "postmaster", "log_statement": "superuser"}

    def __init__(self, role="primary", system_identifier="7000", base=None, auto=None, command_line=None):
        self.role = role
        self.system_identifier = system_identifier
        self.base = dict(base or {"password_encryption": "md5", "logging_collector": "off"})
        self.auto = dict(auto or {})
        self.command_line = dict(command_line or {})
        self.loaded = {}
        self.statements = []
        self.reload()

    def effective(self, name):
        for layer in (self.command_line, self.auto, self.base):
            if name in layer:
                return layer[name]
        return None

    def node(self):
        return {"role": self.role, "system_identifier": self.system_identifier}

    def setting(self, name):
        if name not in self.CONTEXT:
            raise fix_pg.FixError("PostgreSQL 설정을 찾지 못했습니다: " + name)
        return {"value": self.loaded.get(name), "auto": self.auto.get(name),
                "context": self.CONTEXT[name], "pending_restart": False}

    def alter_system(self, name, value):
        fix_pg.setting_name(name)
        self.statements.append(("ALTER SYSTEM", name, value))
        if value is None:
            self.auto.pop(name, None)
        else:
            self.auto[name] = value

    def reload(self):
        self.loaded = {name: self.effective(name) for name in self.CONTEXT}


class ManifestCase(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        fix_state.save(self.root, {"contract_version": 2, "code": CODE, "state": "pending", "files": []})

    def tearDown(self):
        self.directory.cleanup()

    def manifest(self):
        return json.loads((self.root / "manifest.json").read_text())

    def apply(self, db, name="password_encryption", value="scram-sha-256", identity=HOST):
        fix_pg.begin(self.root, CODE, db, identity)
        fix_pg.apply_setting(self.root, CODE, db, name, value, sleep=lambda _: None)

    def seal(self, db):
        fix_pg.seal(self.root, CODE, db)
        data = self.manifest()
        data["state"] = "applied"
        fix_state.save(self.root, data)


class SettingTest(ManifestCase):
    def test_apply_records_node_and_previous_state_before_change(self):
        db = FakePostgreSQL()
        self.apply(db)
        pg = self.manifest()["pg"]
        self.assertEqual(pg["node"], {"hostname": "db-a", "machine_id": "m-a",
                                      "role": "primary", "system_identifier": "7000"})
        self.assertEqual(pg["settings"], [{"name": "password_encryption", "value": "scram-sha-256",
                                           "auto_before": None, "value_before": "md5"}])
        self.assertEqual(db.setting("password_encryption")["value"], "scram-sha-256")
        fix_pg.verify(self.root, CODE, db)

    def test_standby_node_can_apply_setting(self):
        db = FakePostgreSQL(role="standby")
        self.apply(db)
        self.assertEqual(self.manifest()["pg"]["node"]["role"], "standby")
        self.assertEqual(db.auto["password_encryption"], "scram-sha-256")

    def test_restore_resets_setting_that_was_not_in_auto_conf(self):
        db = FakePostgreSQL()
        self.apply(db)
        fix_pg.restore(self.root, CODE, db, sleep=lambda _: None)
        self.assertNotIn("password_encryption", db.auto)
        self.assertEqual(db.setting("password_encryption")["value"], "md5")
        self.assertEqual(db.statements[-1], ("ALTER SYSTEM", "password_encryption", None))

    def test_restore_sets_previous_auto_conf_value(self):
        db = FakePostgreSQL(base={"password_encryption": "scram-sha-256"}, auto={"password_encryption": "md5"})
        self.apply(db)
        fix_pg.restore(self.root, CODE, db, sleep=lambda _: None)
        self.assertEqual(db.auto["password_encryption"], "md5")
        self.assertEqual(db.setting("password_encryption")["value"], "md5")

    def test_restart_only_setting_is_refused_without_change(self):
        db = FakePostgreSQL()
        fix_pg.begin(self.root, CODE, db, HOST)
        with self.assertRaisesRegex(fix_pg.FixError, "재시작"):
            fix_pg.apply_setting(self.root, CODE, db, "logging_collector", "on", sleep=lambda _: None)
        self.assertEqual(db.statements, [])
        self.assertEqual(self.manifest()["pg"]["settings"], [])

    def test_command_line_override_fails_and_restore_undoes_auto_conf(self):
        db = FakePostgreSQL(command_line={"password_encryption": "md5"})
        with self.assertRaisesRegex(fix_pg.FixError, "기동 인자"):
            self.apply(db)
        self.assertEqual(db.auto["password_encryption"], "scram-sha-256")
        fix_pg.restore(self.root, CODE, db, sleep=lambda _: None)
        self.assertNotIn("password_encryption", db.auto)

    def test_verify_detects_value_changed_after_apply(self):
        db = FakePostgreSQL()
        self.apply(db)
        db.alter_system("password_encryption", "md5")
        db.reload()
        with self.assertRaises(fix_pg.FixError):
            fix_pg.verify(self.root, CODE, db)

    def test_same_setting_twice_in_one_backup_is_refused(self):
        db = FakePostgreSQL()
        self.apply(db)
        with self.assertRaises(fix_pg.FixError):
            fix_pg.apply_setting(self.root, CODE, db, "password_encryption", "md5", sleep=lambda _: None)


class ValidateTest(ManifestCase):
    def test_setting_rollback_on_same_node_is_allowed(self):
        db = FakePostgreSQL()
        self.apply(db)
        self.seal(db)
        fix_pg.validate(self.root, CODE, db, HOST)

    def test_setting_rollback_on_other_host_is_refused(self):
        db = FakePostgreSQL()
        self.apply(db)
        self.seal(db)
        for identity in ({"hostname": "db-b", "machine_id": "m-a"}, {"hostname": "db-a", "machine_id": "m-b"}):
            with self.subTest(identity=identity), self.assertRaisesRegex(fix_pg.FixError, "백업한 노드"):
                fix_pg.validate(self.root, CODE, db, identity)

    def test_setting_rollback_after_failover_on_same_host_is_allowed(self):
        db = FakePostgreSQL()
        self.apply(db)
        self.seal(db)
        db.role = "standby"
        fix_pg.validate(self.root, CODE, db, HOST)

    def test_other_cluster_is_refused(self):
        db = FakePostgreSQL()
        self.apply(db)
        self.seal(db)
        db.system_identifier = "7001"
        with self.assertRaisesRegex(fix_pg.FixError, "클러스터"):
            fix_pg.validate(self.root, CODE, db, HOST)

    def test_changed_after_apply_is_refused(self):
        db = FakePostgreSQL()
        self.apply(db)
        self.seal(db)
        db.alter_system("password_encryption", "md5")
        db.reload()
        with self.assertRaisesRegex(fix_pg.FixError, "바뀌어"):
            fix_pg.validate(self.root, CODE, db, HOST)

    def test_unsealed_setting_record_is_refused(self):
        db = FakePostgreSQL()
        self.apply(db)
        with self.assertRaisesRegex(fix_pg.FixError, "완료되지"):
            fix_pg.validate(self.root, CODE, db, HOST)

    def role_backup(self, db):
        fix_pg.begin(self.root, CODE, db, HOST)
        data = self.manifest()
        data["pg"]["roles"].append({"name": "app_old", "attribute": "rolcanlogin", "before": True, "after": False})
        data["state"] = "applied"
        fix_state.save(self.root, data)

    def test_role_rollback_is_allowed_on_new_primary_of_same_cluster(self):
        db = FakePostgreSQL()
        self.role_backup(db)
        fix_pg.validate(self.root, CODE, db, {"hostname": "db-b", "machine_id": "m-b"})

    def test_role_rollback_is_refused_on_standby(self):
        db = FakePostgreSQL()
        self.role_backup(db)
        db.role = "standby"
        with self.assertRaisesRegex(fix_pg.FixError, "primary"):
            fix_pg.validate(self.root, CODE, db, HOST)


class SqlTest(unittest.TestCase):
    def test_setting_name_rejects_injection(self):
        for name in ("password_encryption; DROP ROLE x", "Password", "", "a b", "x" * 64, None):
            with self.subTest(name=name), self.assertRaises(fix_pg.FixError):
                fix_pg.setting_name(name)
        self.assertEqual(fix_pg.setting_name("pgaudit.log"), "pgaudit.log")

    def test_sql_literal_escapes_quotes(self):
        self.assertEqual(fix_pg.sql_literal("a'b"), "'a''b'")
        with self.assertRaises(fix_pg.FixError):
            fix_pg.sql_literal("a\x00b")


class StateTest(unittest.TestCase):
    def test_check_result_mapping(self):
        raw = json.dumps({"schema_version": 1, "code": CODE, "status": "fail", "evidence": "x"})
        self.assertEqual(fix_state.checked_result(CODE, 1, raw)["assessment"], "automatic")
        manual = fix_state.checked_result(CODE, 2, raw)
        self.assertEqual((manual["status"], manual["assessment"]), ("unknown", "manual"))
        with self.assertRaises(ValueError):
            fix_state.checked_result(CODE, 0, raw)
        with self.assertRaises(ValueError):
            fix_state.checked_result("D-01", 1, raw)

    def test_report_uses_postgresql_scope_and_after_status(self):
        before = json.dumps({"status": "fail", "assessment": "automatic"})
        after = json.dumps({"status": "pass", "assessment": "automatic"})
        stdin = "\0".join([before, after, "메시지", "변경 1"]) + "\0"
        report = fix_state.report([CODE, "제목", "apply", "applied", "fix_applied", "", "true", "not_requested",
                                   "PostgreSQL", "false", "--accept-access-impact"], stdin)
        self.assertEqual((report["scope"], report["status"], report["plan"]), ("PostgreSQL", "pass", ["변경 1"]))
        self.assertIsNone(report["backup_id"])
        self.assertTrue(report["changed"])
        self.assertEqual((report["consent_required"], report["consent_flag"]), (False, None))

    def test_report_consent_fields_are_additive(self):
        stdin = "\0".join(["", "", "메시지"]) + "\0"
        base = [CODE, "제목", "dry-run", "planned", "dry_run", "", "false", "not_requested", "PostgreSQL"]
        report = fix_state.report(base + ["true", "--accept-access-impact"], stdin)
        self.assertEqual((report["consent_required"], report["consent_flag"]), (True, "--accept-access-impact"))
        legacy = {"schema_version", "contract_version", "code", "scope", "title", "operation", "outcome",
                  "reason_code", "status", "assessment", "backup_id", "changed", "rollback", "before", "after",
                  "plan", "message", "evidence", "evidence_items"}
        self.assertEqual(set(report) - legacy, {"consent_required", "consent_flag"})
        self.assertEqual(report["contract_version"], 2)
        with self.assertRaises(ValueError):
            fix_state.report(base + ["yes", "--accept-access-impact"], stdin)

    def test_load_rejects_other_control(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fix_state.save(root, {"contract_version": 2, "code": "D-26", "state": "pending", "files": []})
            with self.assertRaises(ValueError):
                fix_state.load(root, CODE)


if __name__ == "__main__":
    unittest.main()
