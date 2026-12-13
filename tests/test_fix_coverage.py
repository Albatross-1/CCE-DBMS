import json
import re
import subprocess
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
CODE_PATTERN = re.compile(r"^\|\s*(D-\d{2})\s*\|")


def readme_codes():
    codes = set()
    for line in (REPO / "README.md").read_text(encoding="utf-8").splitlines():
        match = CODE_PATTERN.match(line)
        if match:
            codes.add(match.group(1))
    return codes


class FixCoverageTests(unittest.TestCase):
    def test_check_scripts_match_readme(self):
        expected = readme_codes()
        actual = {path.stem for path in (REPO / "check").glob("D-*.sh")}
        self.assertEqual(actual, expected)

    def test_fix_scripts_match_check_scripts(self):
        expected = {path.stem for path in (REPO / "check").glob("D-*.sh")}
        actual = {path.name[:-len("-fix.sh")] for path in (REPO / "fix").glob("D-*-fix.sh")}
        self.assertEqual(actual, expected)

    def test_each_fix_describes_its_matching_control(self):
        automatic = {"D-02", "D-03", "D-08", "D-14", "D-26"}
        for code in sorted(readme_codes()):
            script = REPO / "fix" / f"{code}-fix.sh"
            result = subprocess.run(["bash", str(script), "--describe"],
                                    check=False, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(result.returncode, 0, code)
            metadata = json.loads(result.stdout)
            self.assertEqual(metadata["code"], code)
            self.assertEqual(metadata["contract_version"], 2)
            self.assertTrue(metadata["title"], code)
            expected_mode = "auto" if code in automatic else "manual"
            self.assertEqual(metadata["mode"], expected_mode, code)

    def test_remediation_guide_catalog_covers_all_controls(self):
        catalog = json.loads((REPO / "fix" / "remediation_guides.json").read_text(encoding="utf-8"))
        self.assertEqual(set(catalog["controls"]), readme_codes())
        for code, guide in catalog["controls"].items():
            with self.subTest(code=code):
                for key in ("resolution_steps", "verification_steps"):
                    self.assertTrue(guide[key])
                    self.assertTrue(all(isinstance(step, str) and step.strip()
                                        for step in guide[key]))

    def test_manual_apply_never_changes_system_state(self):
        for code in sorted(readme_codes()):
            script = REPO / "fix" / f"{code}-fix.sh"
            described = subprocess.run(["bash", str(script), "--describe"], check=False,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       universal_newlines=True)
            metadata = json.loads(described.stdout)
            if metadata["mode"] == "auto":
                continue
            with self.subTest(code=code):
                result = subprocess.run(["bash", str(script), "--apply"], check=False,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        universal_newlines=True, timeout=30)
                self.assertEqual(result.returncode, 2, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report.get("code"), code)
                self.assertEqual(report.get("outcome"), "rejected")
                self.assertEqual(report.get("reason_code"), "manual_action_required")
                self.assertFalse(report.get("changed"))
                self.assertIn("--describe", report.get("message", ""))

    def test_manual_checks_have_shared_result_helper(self):
        self.assertTrue((REPO / "check" / "manual_check.py").is_file())

    def test_manual_check_wrappers_return_unknown(self):
        actual_manual = set()
        for script in sorted((REPO / "check").glob("D-*.sh")):
            if "manual_check.py" not in script.read_text(encoding="utf-8"):
                continue
            actual_manual.add(script.stem)
            result = subprocess.run(["bash", str(script)], check=False,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    universal_newlines=True)
            self.assertEqual(result.returncode, 2, script.stem)
            report = json.loads(result.stdout)
            self.assertEqual(report["code"], script.stem)
            self.assertEqual(report["status"], "unknown")
        self.assertEqual(actual_manual, {"D-05", "D-09", "D-17"})

    def test_not_applicable_checks_say_so(self):
        for script in sorted((REPO / "check").glob("D-*.sh")):
            if "not_applicable.py" not in script.read_text(encoding="utf-8"):
                continue
            result = subprocess.run(["bash", str(script)], check=False,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    universal_newlines=True)
            self.assertEqual(result.returncode, 0, script.stem)
            report = json.loads(result.stdout)
            self.assertEqual(report["code"], script.stem)
            self.assertEqual(report["status"], "not_applicable")

    def test_every_check_emits_json_consistent_with_exit_status(self):
        expected_status = {0: {"pass", "not_applicable"},
                           1: {"fail"}, 2: {"unknown"}}
        for script in sorted((REPO / "check").glob("D-*.sh")):
            with self.subTest(code=script.stem):
                result = subprocess.run(["bash", str(script)], check=False,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        universal_newlines=True, timeout=30)
                self.assertIn(result.returncode, expected_status, result.stderr)
                try:
                    report = json.loads(result.stdout)
                except ValueError:
                    self.fail("{} did not emit JSON: {}".format(script.stem, result.stderr))
                self.assertEqual(report.get("schema_version"), 1)
                self.assertEqual(report.get("code"), script.stem)
                self.assertIn(report.get("status"), expected_status[result.returncode])


if __name__ == "__main__":
    unittest.main()
