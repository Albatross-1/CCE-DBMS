import json
import sys
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "fix"))
import fix_pg
import fix_state


class SqlPlanTests(unittest.TestCase):
    def test_role_identifiers_are_quoted(self):
        self.assertEqual(fix_pg.sql_identifier('team"api'), '"team""api"')

    def test_role_identifiers_reject_control_characters(self):
        with self.assertRaises(fix_pg.FixError):
            fix_pg.sql_identifier("bad\x00role")

    def test_d02_plan_protects_admin_and_allows_approved_roles(self):
        roles = [
            {"name": "postgres", "login": True, "superuser": True, "replication": False},
            {"name": "app", "login": True, "superuser": False, "replication": False},
            {"name": "intruder", "login": True, "superuser": False, "replication": False},
        ]
        plan = fix_pg.plan_lock(roles, ["app"], set())
        self.assertEqual([row["kind"] for row in plan], ["protected", "allowed", "target"])

    def test_d02_rejects_missing_allowlist(self):
        with self.assertRaises(fix_pg.BaselineMissing):
            fix_pg.plan_lock([], None, set())

    def test_check_result_requires_matching_json_and_exit_code(self):
        raw = json.dumps({"schema_version": 1, "code": "D-08", "status": "fail"})
        result = fix_state.checked_result("D-08", 1, raw)
        self.assertEqual(result["assessment"], "automatic")
        with self.assertRaises(ValueError):
            fix_state.checked_result("D-08", 0, raw)


if __name__ == "__main__":
    unittest.main()
