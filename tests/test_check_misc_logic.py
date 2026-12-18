"""Exercise the remaining automated checks without connecting to a live database."""
import io
import json
import os
import re
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load_embedded(code):
    text = (ROOT / "check" / (code + ".sh")).read_text(encoding="utf-8")
    body = text.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    source, marker, tail = body.rpartition("sys.exit(report())")
    if not marker or tail.strip():
        raise AssertionError("{} has an unexpected Python entry point".format(code))
    namespace = {"__name__": "check_" + code}
    exec(compile(source, str(ROOT / "check" / (code + ".sh")), "exec"), namespace)
    return namespace


def run_report(namespace, baseline=None):
    output = io.StringIO()
    with mock.patch.dict(os.environ, {"ALBATROSS_CCE_BASELINE": json.dumps(baseline or {})}), \
            redirect_stdout(output):
        rc = namespace["report"]()
    return rc, json.loads(output.getvalue())


class D07ProcessIdentityTest(unittest.TestCase):
    def run_case(self, uid_lines):
        namespace = load_embedded("D-07")
        namespace["command"] = mock.Mock(side_effect=[
            "postgresql-16.service loaded active running PostgreSQL 16",
            "/var/lib/postgresql/16/main",
        ])

        def fake_open(path, *args, **kwargs):
            if path == "/var/lib/postgresql/16/main/postmaster.pid":
                return io.StringIO("4321\n")
            if path == "/proc/4321/status":
                return io.StringIO("Name:\tpostgres\nUid:\t{}\n".format(uid_lines))
            raise AssertionError("unexpected file read: {}".format(path))

        with mock.patch("builtins.open", side_effect=fake_open):
            return run_report(namespace)

    def test_non_root_master_passes(self):
        rc, report = self.run_case("26\t26\t26\t26")
        self.assertEqual((rc, report["status"]), (0, "pass"))
        self.assertIn("비root", report["evidence"])
        self.assertTrue(report["observations"][0]["ok"])

    def test_root_master_fails(self):
        rc, report = self.run_case("0\t0\t0\t0")
        self.assertEqual((rc, report["status"]), (1, "fail"))
        self.assertIn("root UID", report["evidence"])
        self.assertFalse(report["observations"][0]["ok"])

    def test_ambiguous_cluster_is_unknown(self):
        namespace = load_embedded("D-07")
        namespace["command"] = mock.Mock(return_value=(
            "postgresql-15.service loaded active running old\n"
            "postgresql-16.service loaded active running new"))
        rc, report = run_report(namespace)
        self.assertEqual((rc, report["status"]), (2, "unknown"))


class D13OdbcInventoryTest(unittest.TestCase):
    def test_absent_odbc_tool_is_not_applicable_pass(self):
        namespace = load_embedded("D-13")
        output = io.StringIO()
        with mock.patch.object(namespace["shutil"], "which", return_value=None), redirect_stdout(output):
            rc = namespace["report"]()
        report = json.loads(output.getvalue())
        self.assertEqual((rc, report["status"], report["reason_code"]), (0, "pass", "not_applicable"))

    def test_installed_unused_drivers_pass(self):
        namespace = load_embedded("D-13")
        output = io.StringIO()
        completed = SimpleNamespace(returncode=1, stdout="", stderr="")
        with mock.patch.object(namespace["shutil"], "which", return_value="/usr/bin/odbcinst"), \
                mock.patch.object(namespace["subprocess"], "run", return_value=completed), redirect_stdout(output):
            rc = namespace["report"]()
        report = json.loads(output.getvalue())
        self.assertEqual((rc, report["status"]), (0, "pass"))
        self.assertEqual(len(report["observations"]), 2)

    def test_installed_datasource_requires_manual_usage_review(self):
        namespace = load_embedded("D-13")
        output = io.StringIO()
        results = [SimpleNamespace(returncode=0, stdout="[PostgreSQL]\n", stderr=""),
                   SimpleNamespace(returncode=0, stdout="[production]\n", stderr="")]
        with mock.patch.object(namespace["shutil"], "which", return_value="/usr/bin/odbcinst"), \
                mock.patch.object(namespace["subprocess"], "run", side_effect=results), redirect_stdout(output):
            rc = namespace["report"]()
        report = json.loads(output.getvalue())
        self.assertEqual((rc, report["status"], report["reason_code"]), (2, "unknown", "manual_review_required"))
        self.assertEqual(report["observations"][1]["current"], "1개")


class D21GrantOptionTest(unittest.TestCase):
    def run_case(self, roles, baseline=None):
        namespace = load_embedded("D-21")

        def query(statement, database="postgres"):
            if "FROM pg_database" in statement:
                return ["app"]
            return roles

        namespace["query"] = query
        return run_report(namespace, baseline)

    def test_no_grant_option_passes(self):
        rc, report = self.run_case([])
        self.assertEqual((rc, report["status"]), (0, "pass"))

    def test_approved_grant_role_passes(self):
        rc, report = self.run_case(["dba"], {"D-21": {"allowed_grant_roles": ["dba"]}})
        self.assertEqual((rc, report["status"]), (0, "pass"))

    def test_unapproved_grant_role_fails(self):
        rc, report = self.run_case(["operator"], {"D-21": {"allowed_grant_roles": ["dba"]}})
        self.assertEqual((rc, report["status"]), (1, "fail"))
        self.assertIn("1개", report["evidence"])
        self.assertIn("operator", report["observations"][0]["target"])
        self.assertFalse(report["observations"][0]["ok"])

    def test_policy_is_required_when_grants_exist(self):
        rc, report = self.run_case(["operator"])
        self.assertEqual((rc, report["status"], report["reason_code"]), (2, "unknown", "baseline_required"))
        self.assertIsNone(report["observations"][0]["ok"])

    def test_secret_like_role_identifier_is_masked(self):
        rc, report = self.run_case(["password=hidden-value"], {"D-21": {"allowed_grant_roles": []}})
        self.assertEqual((rc, report["status"]), (1, "fail"))
        self.assertIn("이름 숨김", report["observations"][0]["target"])
        self.assertNotIn("hidden-value", json.dumps(report, ensure_ascii=False))

    def test_many_violations_keep_decisive_roles_before_the_omission_marker(self):
        roles = ["operator{:02d}".format(index) for index in range(40)]
        rc, report = self.run_case(roles, {"D-21": {"allowed_grant_roles": ["dba"]}})
        self.assertEqual((rc, report["status"]), (1, "fail"))
        self.assertEqual(len(report["observations"]), 30)
        self.assertTrue(all(row["ok"] is False for row in report["observations"][:29]))
        self.assertEqual(report["observations"][-1]["target"], "(생략)")


class D22ResourceLimitTest(unittest.TestCase):
    def run_case(self, current, baseline):
        namespace = load_embedded("D-22")

        def query(statement):
            keys = re.findall(r"current_setting\('([a-z_][a-z0-9_.]*)', true\)", statement)
            return {key: current.get(key) for key in keys}

        namespace["query"] = query
        return run_report(namespace, baseline)

    def test_required_settings_pass(self):
        baseline = {"D-22": {"required_settings": {"statement_timeout": "30s", "lock_timeout": "5s"}}}
        rc, report = self.run_case({"statement_timeout": "30s", "lock_timeout": "5s"}, baseline)
        self.assertEqual((rc, report["status"]), (0, "pass"))
        self.assertIn("statement_timeout", {row["target"] for row in report["observations"]})

    def test_mismatched_setting_fails(self):
        baseline = {"D-22": {"required_settings": {"statement_timeout": "30s"}}}
        rc, report = self.run_case({"statement_timeout": "0"}, baseline)
        self.assertEqual((rc, report["status"]), (1, "fail"))
        self.assertFalse(report["observations"][0]["ok"])

    def test_missing_policy_is_unknown(self):
        rc, report = self.run_case({}, {})
        self.assertEqual((rc, report["status"], report["reason_code"]), (2, "unknown", "baseline_required"))
        self.assertEqual(report["observations"][0]["target"], "D-22.required_settings")

    def test_sensitive_setting_values_are_masked_without_changing_verdict(self):
        baseline = {"D-22": {"required_settings": {"primary_conninfo": "password=expected-secret"}}}
        rc, report = self.run_case({"primary_conninfo": "password=actual-secret"}, baseline)
        self.assertEqual((rc, report["status"]), (1, "fail"))
        row = report["observations"][0]
        self.assertEqual((row["current"], row["expected"]), ("(값 숨김)", None))
        self.assertNotIn("actual-secret", json.dumps(report, ensure_ascii=False))
        self.assertNotIn("expected-secret", json.dumps(report, ensure_ascii=False))

    def test_many_settings_keep_violations_before_the_omission_marker(self):
        required = {"D-22": {"required_settings": {"guc_{:02d}".format(index): "on" for index in range(40)}}}
        current = {key: "off" for key in required["D-22"]["required_settings"]}
        rc, report = self.run_case(current, required)
        self.assertEqual((rc, report["status"]), (1, "fail"))
        self.assertEqual(len(report["observations"]), 30)
        self.assertTrue(all(row["ok"] is False for row in report["observations"][:29]))
        self.assertEqual(report["observations"][-1]["target"], "(생략)")


if __name__ == "__main__":
    unittest.main()
