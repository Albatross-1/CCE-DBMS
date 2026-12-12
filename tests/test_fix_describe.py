"""fix/D-XX-fix.sh의 --describe 계약과 권한 없는 실행의 거부 동작을 확인한다 (DB 접속 없음)."""
import json
import os
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
CONSENT = "--accept-access-impact"
# 계획에서 확정한 처리 방식. 아직 만들지 않은 스크립트도 여기 기준으로 검사한다.
EXPECTED = {
    "D-01": ("manual", True, None),
    "D-02": ("auto", False, CONSENT),
    "D-03": ("auto", False, CONSENT),
    "D-04": ("manual", True, None),
    "D-06": ("manual", True, None),
    "D-08": ("auto", False, None),
    "D-10": ("manual", True, None),
    "D-11": ("manual", True, None),
    "D-14": ("auto", False, None),
    "D-20": ("manual", True, None),
    "D-25": ("manual", True, None),
    # log_statement를 ddl·all로 바꿀 때만 계획 단계에서 require_consent로 동의를 요구한다.
    "D-26": ("auto", False, None),
}


def scripts():
    return sorted((ROOT / "fix").glob("D-*-fix.sh"))


def run(script, *args):
    return subprocess.run(["bash", str(script)] + list(args), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, stdin=subprocess.DEVNULL, env=dict(os.environ))


class FixDescribeTest(unittest.TestCase):
    def test_scripts_exist_for_known_controls_only(self):
        self.assertTrue(scripts())
        for script in scripts():
            self.assertIn(script.name[:4], EXPECTED)
            self.assertTrue((ROOT / "check" / (script.name[:4] + ".sh")).is_file())

    def test_every_entry_point_describes_its_contract(self):
        for script in scripts():
            with self.subTest(script=script.name):
                result = run(script, "--describe")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, "")
                report = json.loads(result.stdout)
                code = report["code"]
                mode, guide_only, consent = EXPECTED[code]
                self.assertEqual(script.name, code + "-fix.sh")
                self.assertEqual(report["schema_version"], 1)
                self.assertEqual(report["contract_version"], 2)
                self.assertEqual(report["mode"], mode)
                self.assertIs(report.get("guide_only", False), guide_only)
                self.assertEqual(report["consent_flag"], consent)
                self.assertEqual(report["requires_consent"], consent is not None)
                self.assertTrue(report["description"].strip())
                self.assertTrue(report["impact"].strip())
                for item in report["inputs"]:
                    self.assertEqual(set(item), {"name", "format", "description", "example", "required"})
                if guide_only:
                    self.assert_guide_commands(report)
                    continue
                command = ["sudo", "fix/" + script.name, "--apply"]
                if consent:
                    command.append(consent)
                for item in report["inputs"]:
                    if item["required"]:
                        command.extend(["--" + item["name"], "<{}>".format(item["name"])])
                self.assertEqual(report["command_template"], command)
                self.assertEqual(report["rollback_command"], command[:2] + ["--rollback", "--backup-id", "<backup_id>"])

    def assert_guide_commands(self, report):
        inputs = {item["name"] for item in report["inputs"]}
        used = set()
        for variant in [report] + report.get("platform_commands", []):
            for key in ("command_template", "rollback_command"):
                command = variant[key]
                self.assertTrue(command and all(isinstance(arg, str) and arg.strip() for arg in command))
                self.assertFalse(any("-fix.sh" in arg for arg in command))
                used.update(re.findall(r"<([^<>]+)>", " ".join(command)))
        self.assertEqual(used, inputs)

    def test_scripts_parse(self):
        for path in sorted((ROOT / "fix").glob("*.sh")):
            with self.subTest(script=path.name):
                result = subprocess.run(["bash", "-n", str(path)], stderr=subprocess.PIPE, universal_newlines=True)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_contract_version(self):
        for script in scripts():
            with self.subTest(script=script.name):
                result = run(script, "--contract-version")
                self.assertEqual((result.returncode, result.stdout), (0, "2\n"))

    def test_describe_rejects_operational_arguments(self):
        for script in scripts():
            for args in (("--describe", "--apply"), ("--apply", "--describe")):
                with self.subTest(script=script.name, args=args):
                    result = run(script, *args)
                    self.assertEqual(result.returncode, 2)
                    report = json.loads(result.stdout)
                    self.assertFalse(report["changed"])
                    self.assertEqual(report["scope"], "PostgreSQL")

    @unittest.skipIf(os.geteuid() == 0, "root에서는 실제 조치가 실행될 수 있어 건너뜁니다.")
    def test_non_root_is_rejected_before_touching_postgresql(self):
        for script in scripts():
            for args in ((), ("--dry-run",), ("--apply",)):
                with self.subTest(script=script.name, args=args):
                    result = run(script, *args)
                    self.assertEqual(result.returncode, 2)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["outcome"], "rejected")
                    self.assertFalse(report["changed"])
                    self.assertIsNone(report["backup_id"])
                    consent = EXPECTED[script.name[:4]][2]
                    self.assertEqual(report["consent_required"], consent is not None)
                    self.assertEqual(report["consent_flag"], consent)

    def test_rollback_requires_valid_backup_id(self):
        script = ROOT / "fix" / "D-08-fix.sh"
        for args in (("--dry-run", "--backup-id", "20260101T000000Z.abcdefgh"), ("--apply", "--apply")):
            with self.subTest(args=args):
                result = run(script, *args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(json.loads(result.stdout)["outcome"], "rejected")


class ConditionalConsentTest(unittest.TestCase):
    """require_consent()의 결과 JSON을 root·DB 없이 fix_common.sh만 불러와 확인한다."""

    SCRIPT = r"""
CODE=D-08
TITLE='동의 테스트'
FIX_METADATA='{}'
source "$1/fix/fix_common.sh"
exec {REPORT_FD}>&1
trap report EXIT
OPERATION=$2
CONSENT=$3
OUTCOME=planned REASON=dry_run EXIT_STATUS=0
if [[ $4 == needed ]]; then require_consent 'log_statement를 ddl로 바꿉니다.'; fi
"""

    def run_case(self, operation, consent, needed):
        result = subprocess.run(["bash", "-c", self.SCRIPT, "test", str(ROOT), operation, consent, needed],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        return result.returncode, json.loads(result.stdout)

    def test_preview_reports_required_consent(self):
        rc, report = self.run_case("dry-run", "0", "needed")
        self.assertEqual((rc, report["outcome"]), (0, "planned"))
        self.assertEqual((report["consent_required"], report["consent_flag"]), (True, CONSENT))
        self.assertIn("[동의 필요]", report["message"])

    def test_apply_without_consent_is_rejected_with_flag(self):
        rc, report = self.run_case("apply", "0", "needed")
        self.assertEqual((rc, report["outcome"], report["reason_code"]), (2, "rejected", "consent_required"))
        self.assertEqual((report["consent_required"], report["consent_flag"]), (True, CONSENT))
        self.assertFalse(report["changed"])

    def test_apply_with_consent_continues(self):
        rc, report = self.run_case("apply", "1", "needed")
        self.assertEqual((rc, report["outcome"]), (0, "planned"))
        self.assertTrue(report["consent_required"])

    def test_no_consent_needed(self):
        for operation in ("dry-run", "apply"):
            with self.subTest(operation=operation):
                rc, report = self.run_case(operation, "0", "none")
                self.assertEqual(rc, 0)
                self.assertEqual((report["consent_required"], report["consent_flag"]), (False, None))


if __name__ == "__main__":
    unittest.main()
