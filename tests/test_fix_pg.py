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
    """postgresql.conf(또는 Patroni DCS) 값, postgresql.auto.conf, 기동 인자의 우선순위를 흉내 낸다.

    숫자 설정은 pg_settings처럼 setting(기본 단위 값)과 unit을 주고, SHOW 값은 PostgreSQL처럼
    나누어떨어지는 가장 큰 단위로 표시한다(60s → 1min).
    """

    SPEC = {  # 이름: (context, vartype, unit)
        "password_encryption": ("user", "enum", None),
        "log_connections": ("superuser-backend", "bool", None),
        "log_disconnections": ("superuser-backend", "bool", None),
        "logging_collector": ("postmaster", "bool", None),
        "log_statement": ("superuser", "enum", None),
        "log_line_prefix": ("sighup", "string", None),
        "data_checksums": ("internal", "bool", None),
        "log_rotation_age": ("sighup", "integer", "min"),
        "log_min_duration_statement": ("superuser", "integer", "ms"),
        "log_rotation_size": ("sighup", "integer", "kB"),
    }
    DEFAULTS = {"password_encryption": "md5", "logging_collector": "off", "log_connections": "off",
                "log_disconnections": "off", "log_statement": "none", "log_line_prefix": "%m [%p] ",
                "data_checksums": "on", "log_rotation_age": "1d", "log_min_duration_statement": "-1",
                "log_rotation_size": "10MB"}

    def __init__(self, role="primary", system_identifier="7000", base=None, auto=None, command_line=None):
        self.role = role
        self.system_identifier = system_identifier
        self.base = dict(self.DEFAULTS)
        self.base.update(base or {})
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

    @staticmethod
    def show(raw, unit):
        if raw in (-1, 0):
            return str(int(raw))
        table, base = fix_pg.unit_scale(unit)
        amount = raw * base
        for name, size in sorted(table.items(), key=lambda item: -item[1]):
            if size >= base and amount % size == 0:
                return "{}{}".format(int(amount // size), name)
        return "{}{}".format(int(raw), unit)

    def setting(self, name):
        if name not in self.SPEC:
            raise fix_pg.SettingMissing("PostgreSQL 설정을 찾지 못했습니다: " + name)
        context, vartype, unit = self.SPEC[name]
        stored = self.loaded.get(name)
        raw, value = stored, stored
        if stored is not None and vartype in fix_pg.NUMERIC:
            number = fix_pg.to_base(stored, unit, vartype)
            raw, value = str(int(number)), self.show(number, unit)
        elif stored is not None and vartype == "bool":
            raw = value = fix_pg.BOOL_WORDS[fix_pg.normalized(stored)]
        return {"value": value, "auto": self.auto.get(name), "context": context, "pending_restart": False,
                "raw": raw, "unit": unit, "vartype": vartype}

    def alter_system(self, name, value):
        fix_pg.setting_name(name)
        self.statements.append(("ALTER SYSTEM", name, value))
        if value is None:
            self.auto.pop(name, None)
        else:
            self.auto[name] = value

    def reload(self):
        self.loaded = {name: self.effective(name) for name in self.SPEC}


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


class PlanSettingsTest(unittest.TestCase):
    """D-26: 기준값에 명시한 설정만 계획하고, reload 가능 여부와 동의 필요를 정한다."""

    def plan(self, required, db=None):
        rows = fix_pg.plan_settings(db or FakePostgreSQL(), "D-26", "required_settings", required)
        return {row["name"]: row for row in rows}

    def test_missing_baseline_is_refused(self):
        with self.assertRaises(fix_pg.BaselineMissing):
            fix_pg.plan_settings(FakePostgreSQL(), "D-26", "required_settings", None)
        self.assertIsNone(fix_pg.baseline("D-26", "required_settings", {}))
        self.assertIsNone(fix_pg.baseline("D-26", "required_settings",
                                          {"ALBATROSS_CCE_BASELINE": '{"D-26": {}}'}))
        with self.assertRaises(fix_pg.FixError):
            fix_pg.baseline("D-26", "required_settings", {"ALBATROSS_CCE_BASELINE": "{"})

    def test_baseline_is_read_from_environment(self):
        env = {"ALBATROSS_CCE_BASELINE": json.dumps({"D-26": {"required_settings": {"log_statement": "ddl"}}})}
        self.assertEqual(fix_pg.baseline("D-26", "required_settings", env), {"log_statement": "ddl"})

    def test_only_listed_settings_are_planned(self):
        self.assertEqual(self.plan({}), {})
        rows = self.plan({"log_connections": True})
        self.assertEqual(set(rows), {"log_connections"})
        self.assertEqual((rows["log_connections"]["status"], rows["log_connections"]["target"]), ("set", "on"))

    def test_backend_contexts_are_reloadable(self):
        rows = self.plan({"log_connections": "on", "log_disconnections": "on", "log_line_prefix": "%m %u "})
        self.assertEqual({row["status"] for row in rows.values()}, {"set"})

    def test_restart_and_internal_settings_are_not_changed(self):
        rows = self.plan({"logging_collector": "on", "data_checksums": "off"})
        self.assertEqual(rows["logging_collector"]["status"], "restart")
        self.assertEqual(rows["data_checksums"]["status"], "restart")

    def test_equal_values_use_check_normalization(self):
        db = FakePostgreSQL(base={"log_statement": "ddl", "logging_collector": "on"})
        rows = self.plan({"log_statement": " DDL ", "logging_collector": True}, db)
        self.assertEqual({row["status"] for row in rows.values()}, {"ok"})

    def test_missing_setting_is_reported(self):
        row = self.plan({"pgaudit.log": "ddl"})["pgaudit.log"]
        self.assertEqual((row["status"], row["consent"]), ("missing", False))

    def test_consent_only_for_log_statement_ddl_mod_or_all(self):
        for value, consent in (("ddl", True), ("ALL", True), ("mod", True), ("none", False)):
            with self.subTest(value=value):
                self.assertIs(self.plan({"log_statement": value})["log_statement"]["consent"], consent)
        db = FakePostgreSQL(base={"log_statement": "ddl", "logging_collector": "on"})
        self.assertFalse(self.plan({"log_statement": "ddl"}, db)["log_statement"]["consent"])
        self.assertFalse(self.plan({"log_connections": "on"})["log_connections"]["consent"])

    def test_invalid_values_are_refused(self):
        for required in ({"log_statement": ""}, {"log_statement": None}, {"log_statement": ["ddl"]},
                         {"log_line_prefix": "a\tb"}, {"bad name": "on"}, ["log_statement"]):
            with self.subTest(required=required), self.assertRaises(fix_pg.FixError):
                self.plan(required)

    def test_plan_line_has_fixed_columns(self):
        rows = self.plan({"pgaudit.log": "ddl", "log_statement": "all", "log_line_prefix": "%m %u "})
        self.assertEqual(fix_pg.plan_line(rows["pgaudit.log"]),
                         "pgaudit.log\t-\tddl\t-\tfalse\tmissing\tfalse\tfalse")
        self.assertEqual(fix_pg.plan_line(rows["log_statement"]).split("\t"),
                         ["log_statement", "none", "all", "superuser", "false", "set", "true", "false"])
        self.assertEqual(fix_pg.plan_line(rows["log_line_prefix"]).split("\t")[2], "%m %u ")

    def test_log_min_duration_statement_needs_consent_unless_disabled(self):
        for value, consent in (("250ms", True), ("0", True), (1000, True), ("1s", True)):
            with self.subTest(value=value):
                self.assertIs(self.plan({"log_min_duration_statement": value})
                              ["log_min_duration_statement"]["consent"], consent)
        db = FakePostgreSQL(base={"log_min_duration_statement": "1s"})
        row = self.plan({"log_min_duration_statement": "-1"}, db)["log_min_duration_statement"]
        self.assertEqual((row["status"], row["consent"]), ("set", False))
        self.assertEqual(self.plan({"log_min_duration_statement": "-1"})["log_min_duration_statement"]["status"], "ok")

    def test_trailing_space_is_kept_for_apply_but_ignored_for_compare(self):
        self.assertEqual(fix_pg.policy_value("log_line_prefix", "%m [%p] "), "%m [%p] ")
        self.assertEqual(self.plan({"log_line_prefix": "%m [%p] "})["log_line_prefix"]["status"], "ok")
        row = self.plan({"log_line_prefix": "%m [%p] %q%u@%d "})["log_line_prefix"]
        self.assertEqual((row["status"], row["target"]), ("set", "%m [%p] %q%u@%d "))
        for value in ("", "   ", "a\nb"):
            with self.subTest(value=value), self.assertRaises(fix_pg.FixError):
                fix_pg.policy_value("log_line_prefix", value)

    def test_units_are_compared_by_value(self):
        db = FakePostgreSQL(base={"log_rotation_age": "1min", "log_rotation_size": "10MB"})
        rows = self.plan({"log_rotation_age": "60s", "log_rotation_size": "10240kB"}, db)
        self.assertEqual({row["status"] for row in rows.values()}, {"ok"})
        self.assertTrue(rows["log_rotation_age"]["notation"])
        rows = self.plan({"log_rotation_age": "1min"}, db)
        self.assertFalse(rows["log_rotation_age"]["notation"])
        self.assertEqual(self.plan({"log_rotation_age": "2h"}, db)["log_rotation_age"]["status"], "set")

    def test_boolean_aliases_are_compared_by_value(self):
        db = FakePostgreSQL(base={"log_connections": "on"})
        row = self.plan({"log_connections": "true"}, db)["log_connections"]
        self.assertEqual((row["status"], row["notation"]), ("ok", True))

    def test_invalid_units_are_refused(self):
        for required in ({"log_rotation_age": "10MB"}, {"log_rotation_age": "1 fortnight"},
                         {"log_rotation_age": "soon"}, {"log_rotation_size": "1min"}):
            with self.subTest(required=required), self.assertRaises(fix_pg.FixError):
                self.plan(required)


class MultiSettingTest(ManifestCase):
    def test_d26_settings_apply_and_restore_in_reverse(self):
        db = FakePostgreSQL()
        fix_pg.begin(self.root, "D-08", db, HOST)
        for name, value in (("log_connections", "on"), ("log_statement", "ddl")):
            fix_pg.apply_setting(self.root, "D-08", db, name, value, sleep=lambda _: None)
        fix_pg.verify(self.root, "D-08", db)
        fix_pg.restore(self.root, "D-08", db, sleep=lambda _: None)
        self.assertEqual(db.auto, {})
        self.assertEqual([item[1] for item in db.statements[-2:]], ["log_statement", "log_connections"])
        self.assertEqual(db.setting("log_statement")["value"], "none")

    def test_apply_keeps_trailing_space(self):
        db = FakePostgreSQL()
        fix_pg.begin(self.root, "D-08", db, HOST)
        value = fix_pg.policy_value("log_line_prefix", "%m [%p] %u ")
        fix_pg.apply_setting(self.root, "D-08", db, "log_line_prefix", value, sleep=lambda _: None)
        self.assertEqual(db.statements[-1], ("ALTER SYSTEM", "log_line_prefix", "%m [%p] %u "))
        self.assertEqual(db.auto["log_line_prefix"], "%m [%p] %u ")
        self.assertEqual(self.manifest()["pg"]["settings"][0]["value"], "%m [%p] %u ")
        fix_pg.verify(self.root, "D-08", db)

    def test_different_unit_notation_is_verified_by_value(self):
        db = FakePostgreSQL()
        fix_pg.begin(self.root, "D-08", db, HOST)
        fix_pg.apply_setting(self.root, "D-08", db, "log_rotation_age", "60s", sleep=lambda _: None)
        self.assertEqual(db.setting("log_rotation_age")["value"], "1min")
        fix_pg.verify(self.root, "D-08", db)
        fix_pg.seal(self.root, "D-08", db)
        fix_pg.restore(self.root, "D-08", db, sleep=lambda _: None)
        self.assertEqual(db.setting("log_rotation_age")["value"], "1d")

    def test_case_difference_is_not_a_verification_failure(self):
        db = FakePostgreSQL()
        fix_pg.begin(self.root, "D-08", db, HOST)
        fix_pg.apply_setting(self.root, "D-08", db, "log_statement", "DDL", sleep=lambda _: None)
        db.loaded["log_statement"] = "ddl"
        fix_pg.verify(self.root, "D-08", db)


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
