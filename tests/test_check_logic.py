import io
import json
import os
import re
import subprocess
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock


REPO = Path(__file__).resolve().parents[1]
HEREDOC = re.compile(r"exec /usr/bin/python3 -I -B - <<'PY'\n(.*?)\nPY\s*$", re.S)


def execute_check(code, baseline, result_data):
    script = (REPO / "check" / (code + ".sh")).read_text(encoding="utf-8")
    match = HEREDOC.search(script)
    if not match:
        raise AssertionError("{} has no embedded checker".format(code))
    output = io.StringIO()

    def fake_run(args, **_kwargs):
        if args[0] == "systemctl":
            value = "postgresql-16.service loaded active running\n"
        elif args[0] == "runuser":
            statement = args[args.index("-c") + 1]
            if code == "D-02":
                if "FROM pg_roles" not in statement:
                    raise AssertionError("unexpected D-02 query")
            elif code == "D-04":
                if "rolcreaterole" not in statement:
                    raise AssertionError("unexpected D-04 query")
            value = json.dumps(result_data)
        else:
            raise AssertionError("unexpected command: {}".format(args[0]))
        return SimpleNamespace(returncode=0, stdout=value, stderr="")

    environment = {"ALBATROSS_CCE_BASELINE": json.dumps(baseline or {})}
    with mock.patch.dict(os.environ, environment, clear=False), \
            mock.patch.object(subprocess, "run", side_effect=fake_run), \
            redirect_stdout(output):
        try:
            exec(compile(match.group(1), str(REPO / "check" / (code + ".sh")), "exec"),
                 {"__name__": "__main__"})
        except SystemExit as exit_signal:
            return exit_signal.code, json.loads(output.getvalue())
    raise AssertionError("{} did not exit".format(code))


class DatabaseCheckLogicTests(unittest.TestCase):
    def test_d02_classifies_allowed_and_unapproved_login_roles(self):
        policy = {"D-02": {"allowed_roles": ["postgres", "app"]}}
        cases = [([], 0, "pass"), (["app"], 0, "pass"),
                 (["intruder"], 1, "fail")]
        for roles, expected_rc, expected_status in cases:
            with self.subTest(roles=roles):
                rows = [{"name": name, "protected": False} for name in roles]
                rc, report = execute_check("D-02", policy, rows)
                self.assertEqual((rc, report["status"]), (expected_rc, expected_status))

    def test_d02_requires_baseline_before_claiming_compliance(self):
        rc, report = execute_check("D-02", None, [])
        self.assertEqual((rc, report["status"]), (2, "unknown"))

    def test_d04_checks_each_privileged_attribute_against_allowlist(self):
        operator = {"name": "operator", "superuser": False, "createrole": True,
                    "createdb": False, "replication": False, "bypassrls": False}
        denied = {"D-04": {"allowed": {"superuser": ["postgres"],
                  "createrole": [], "createdb": [], "replication": [], "bypassrls": []}}}
        allowed = {"D-04": {"allowed": {"superuser": ["postgres"],
                   "createrole": ["operator"], "createdb": [],
                   "replication": [], "bypassrls": []}}}
        rc, report = execute_check("D-04", denied, [operator])
        self.assertEqual((rc, report["status"]), (1, "fail"))
        rc, report = execute_check("D-04", allowed, [operator])
        self.assertEqual((rc, report["status"]), (0, "pass"))
