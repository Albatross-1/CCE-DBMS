"""fix/D-XX-fix.sh의 --describe 계약과 권한 없는 실행의 거부 동작을 확인한다 (DB 접속 없음)."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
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


class D26PlanTest(unittest.TestCase):
    """D-26 fix_plan의 bash 처리(계획 줄 해석, 조건부 동의, 재시작 안내)를 가짜 pgstate로 확인한다."""

    SCRIPT = r"""
source "$1/fix/D-26-fix.sh"
pgstate() {
    case $1 in
        node) printf 'primary\t7000\tdb-a\n' ;;
        plan-settings)
            [[ $PLAN != missing ]] || { echo '기준값 D-26.required_settings가 지정되지 않아 조치하지 않습니다.' >&2; return 2; }
            printf '%b' "$PLAN" ;;
        setting) printf '%s\t-\tpostmaster\tfalse\n' "$COLLECTOR" ;;
        *) return 3 ;;
    esac
}
exec {REPORT_FD}>&1
trap report EXIT
OPERATION=$2
CONSENT=$3
fix_plan
OUTCOME=planned REASON=dry_run
declare -p SET_VALUES >&2
"""

    def run_plan(self, plan, operation="dry-run", consent="0", collector="on"):
        with tempfile.TemporaryDirectory() as directory:
            fix = Path(directory) / "fix"
            fix.mkdir()
            for path in (ROOT / "fix").iterdir():
                if path.suffix in {".sh", ".py"}:
                    text = path.read_text()
                    if path.name == "D-26-fix.sh":
                        self.assertTrue(text.rstrip().endswith('fix_main "$@"'))
                        text = text.rstrip()[:-len('fix_main "$@"')]
                    (fix / path.name).write_text(text)
            env = dict(os.environ, PLAN=plan, COLLECTOR=collector)
            result = subprocess.run(["bash", "-c", self.SCRIPT, "test", directory, operation, consent],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env)
        self.stderr = result.stderr
        return result.returncode, json.loads(result.stdout)

    LOG_STATEMENT = r"log_statement\tnone\tddl\tsuperuser\tfalse\tset\ttrue\tfalse\n"
    CONNECTIONS = r"log_connections\toff\ton\tsuperuser-backend\tfalse\tset\tfalse\tfalse\n"
    COLLECTOR = r"logging_collector\toff\ton\tpostmaster\tfalse\trestart\tfalse\tfalse\n"
    PREFIX = r"log_line_prefix\t%m\t%m [%p] \tsighup\tfalse\tset\tfalse\tfalse\n"
    ROTATION = r"log_rotation_age\t1min\t60s\tsighup\tfalse\tok\tfalse\ttrue\n"

    def test_preview_lists_changes_and_requires_consent(self):
        rc, report = self.run_plan(self.CONNECTIONS + self.LOG_STATEMENT)
        self.assertEqual(rc, 0)
        self.assertEqual(len(report["plan"]), 2)
        self.assertTrue(report["plan"][1].startswith("log_statement: none -> ddl"))
        self.assertEqual((report["consent_required"], report["consent_flag"]), (True, CONSENT))
        self.assertIn("Loki", report["message"])
        self.assertIn("/opt/albatross-patroni/bin/patronictl -c /etc/albatross/db-ha/patroni.yml edit-config"
                      " -p log_connections=on -p log_statement=ddl", report["message"])

    def test_apply_without_consent_is_rejected(self):
        rc, report = self.run_plan(self.LOG_STATEMENT, operation="apply")
        self.assertEqual((rc, report["outcome"], report["reason_code"]), (2, "rejected", "consent_required"))
        self.assertTrue(report["consent_required"])
        rc, report = self.run_plan(self.LOG_STATEMENT, operation="apply", consent="1")
        self.assertEqual((rc, report["outcome"]), (0, "planned"))

    def test_changes_without_log_statement_need_no_consent(self):
        rc, report = self.run_plan(self.CONNECTIONS, operation="apply")
        self.assertEqual(rc, 0)
        self.assertEqual((report["consent_required"], report["consent_flag"]), (False, None))

    def test_restart_setting_is_only_guided(self):
        rc, report = self.run_plan(self.COLLECTOR, collector="off")
        self.assertEqual((rc, report["plan"]), (0, []))
        self.assertIn("pending_restart: logging_collector=on", report["message"])
        self.assertIn("restart <클러스터 이름> --pending", report["message"])
        self.assertIn("Telegraf→Loki 수집이 끊깁니다", report["message"])

    def test_trailing_space_reaches_apply_values(self):
        rc, report = self.run_plan(self.PREFIX)
        self.assertEqual(rc, 0)
        self.assertIn('declare -a SET_VALUES=([0]="%m [%p] ")', self.stderr)
        self.assertIn("%m [%p]  (이 노드", report["plan"][0])
        self.assertIn("edit-config -p 'log_line_prefix=%m [%p] '\n", report["message"])

    def test_hint_quoting_round_trips_through_shell(self):
        script = 'source "$1/fix/fix_common.sh"; source "$1/fix/fix_pg.sh"; pg_shell_quote "$2"; printf "%s" "$REPLY"'
        for value in ("log_statement=ddl", "log_line_prefix=%m [%p] ", "x=it's", "a=$HOME"):
            with self.subTest(value=value):
                quoted = subprocess.run(["bash", "-c", script, "test", str(ROOT), value], stdout=subprocess.PIPE,
                                        universal_newlines=True, check=True).stdout
                echoed = subprocess.run(["bash", "-c", "printf %s " + quoted], stdout=subprocess.PIPE,
                                        universal_newlines=True, check=True).stdout
                self.assertEqual(echoed, value)

    def test_notation_difference_is_warned(self):
        rc, report = self.run_plan(self.ROTATION)
        self.assertEqual((rc, report["plan"]), (0, []))
        self.assertIn("SHOW 표시값을 문자열로 비교", report["message"])
        self.assertIn("'60s'과 현재값 '1min'은 같은 값", report["message"])
        self.assertNotIn("[수동] 점검은 logging_collector=on", report["message"])

    def test_logging_collector_off_outside_baseline_is_guided_not_set(self):
        rc, report = self.run_plan(self.CONNECTIONS, collector="off")
        self.assertEqual(len(report["plan"]), 1)
        self.assertIn("[수동] 점검은 logging_collector=on을 요구합니다(현재 off)", report["message"])
        self.assertIn("Telegraf→Loki 수집이 끊깁니다", report["message"])

    def test_missing_baseline_exits_2(self):
        rc, report = self.run_plan("missing", operation="apply", consent="1")
        self.assertEqual((rc, report["outcome"], report["reason_code"]), (2, "rejected", "baseline_missing"))
        self.assertIn("기준값 D-26.required_settings", report["message"])


class D14PlanTest(unittest.TestCase):
    """D-14 fix_plan의 bash 처리(계획 줄 해석, 수동 조치, Patroni 주의)를 가짜 pgstate로 확인한다."""

    SCRIPT = r"""
source "$1/fix/D-14-fix.sh"
pgstate() {
    case $1 in
        node) printf 'standby\t7000\tdb-a\n' ;;
        plan-files) printf '%b' "$PLAN" ;;
        *) return 3 ;;
    esac
}
exec {REPORT_FD}>&1
trap report EXIT
OPERATION=dry-run
fix_plan
OUTCOME=planned REASON=dry_run
declare -p FILES MODES OWNERS >&2
"""

    def run_plan(self, plan):
        with tempfile.TemporaryDirectory() as directory:
            fix = Path(directory) / "fix"
            fix.mkdir()
            for path in (ROOT / "fix").iterdir():
                if path.suffix in {".sh", ".py"}:
                    text = path.read_text()
                    if path.name == "D-14-fix.sh":
                        text = text.rstrip()[:-len('fix_main "$@"')]
                    (fix / path.name).write_text(text)
            result = subprocess.run(["bash", "-c", self.SCRIPT, "test", directory], stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, universal_newlines=True, env=dict(os.environ, PLAN=plan))
        return result.returncode, json.loads(result.stdout), result.stderr

    def test_changes_manual_rows_and_standby_are_handled(self):
        plan = (r"change\tdir\t/srv/pg data\t26\t0750\t0700\t-\n"
                r"change\tfile\t/srv/pg data/pg_hba.conf\t26\t0644\t0640\t-\n"
                r"ok\tfile\t/srv/pg data/postgresql.conf\t26\t0600\t0600\t-\n"
                r"manual\tfile\t/srv/pg data/pg_ident.conf\t1001\t0644\t-\t소유자 UID 1001가 root·postgres가 아니라 바꾸지 않습니다\n"
                r"note\t-\t-\t-\t-\t-\tpg_file_settings에 오류\n")
        rc, report, stderr = self.run_plan(plan)
        self.assertEqual(rc, 0)
        self.assertEqual(report["plan"], ["/srv/pg data: 권한 0750 -> 0700 (UID 26 유지)",
                                          "/srv/pg data/pg_hba.conf: 권한 0644 -> 0640 (UID 26 유지)"])
        self.assertIn('declare -a FILES=([0]="/srv/pg data" [1]="/srv/pg data/pg_hba.conf")', stderr)
        self.assertIn('declare -a MODES=([0]="0700" [1]="0640")', stderr)
        self.assertIn("[수동] /srv/pg data/pg_ident.conf: 소유자 UID 1001", report["message"])
        self.assertIn("[주의] pg_file_settings에 오류", report["message"])
        self.assertIn("Patroni는 재시작할 때 postgresql.conf와 pg_hba.conf를 다시 만들어", report["message"])
        self.assertIn("노드: db-a (standby)", report["message"])
        self.assertEqual((report["consent_required"], report["consent_flag"]), (False, None))

    def test_unknown_status_is_rejected(self):
        rc, report, _ = self.run_plan(r"weird\tfile\t/x\t0\t0644\t0640\t-\n")
        self.assertEqual((rc, report["outcome"]), (2, "rejected"))


class RolePlanTest(unittest.TestCase):
    """D-02·D-03 fix_plan의 bash 처리를 가짜 pgstate로 확인한다(root·DB 없음)."""

    SCRIPT = r"""
source "$1/fix/$2-fix.sh"
pgstate() {
    case $1 in
        node) printf '%s\t7000\tdb-a\n' "$NODE_ROLE" ;;
        plan-lock|plan-expiry)
            shift
            printf '%s\n' "$*" > "$ARGS_FILE"
            [[ $PLAN_RC == 0 ]] || { echo "$PLAN_MESSAGE" >&2; return "$PLAN_RC"; }
            printf '%b' "$PLAN" ;;
        *) return 3 ;;
    esac
}
exec {REPORT_FD}>&1
trap report EXIT
OPERATION=dry-run
shift 2
while (( $# )); do OPTION_USED=1; fix_option "$@"; shift "$OPTION_USED"; done
fix_plan
OUTCOME=planned REASON=dry_run
[[ -z $FIX_SKIP_REASON ]] || { OUTCOME=no_change; REASON=$FIX_SKIP_REASON; }
declare -p TARGETS >&2
"""

    def run_plan(self, code, plan="", role="primary", rc=0, message="", args=()):
        with tempfile.TemporaryDirectory() as directory:
            fix = Path(directory) / "fix"
            fix.mkdir()
            for path in (ROOT / "fix").iterdir():
                if path.suffix in {".sh", ".py"}:
                    text = path.read_text()
                    if path.name == code + "-fix.sh":
                        text = text.rstrip()[:-len('fix_main "$@"')]
                    (fix / path.name).write_text(text)
            args_file = Path(directory) / "args"
            env = dict(os.environ, PLAN=plan, NODE_ROLE=role, PLAN_RC=str(rc), PLAN_MESSAGE=message,
                       ARGS_FILE=str(args_file))
            result = subprocess.run(["bash", "-c", self.SCRIPT, "test", directory, code] + list(args),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env)
            passed = args_file.read_text() if args_file.exists() else None
        return result.returncode, json.loads(result.stdout), result.stderr, passed

    LOCK = (r"protected\tpostgres\t1\t-\t-\t기본 관리 역할 postgres, rolsuper\n"
            r"protected\treplicator\t2\t-\t-\trolreplication\n"
            r"allowed\tapp\t5\t-\t-\t허용 목록\n"
            r"target\tstale one\t2\t-\t-\t허용 목록 밖\n"
            r"skipped\tstale2\t0\t-\t-\t--role로 지정하지 않음\n"
            r"in_use\talbatross_app\t4\t-\t-\t현재 접속 세션 4개\n")

    def test_d02_preview_lists_targets_protected_and_sessions(self):
        rc, report, stderr, passed = self.run_plan("D-02", self.LOCK, args=("--role", "stale one"))
        self.assertEqual(rc, 0)
        self.assertEqual(passed, "-- stale one\n")
        self.assertEqual(report["plan"], ["stale one: LOGIN -> NOLOGIN (현재 접속 세션 2개는 유지)"])
        self.assertIn('declare -a TARGETS=([0]="stale one")', stderr)
        message = report["message"]
        self.assertIn("보호 역할(항상 제외) 2개: postgres(기본 관리 역할 postgres, rolsuper) replicator(rolreplication)", message)
        self.assertIn("허용 목록 역할 1개: app", message)
        self.assertIn("--role로 제외한 대상 1개: stale2", message)
        self.assertIn("이미 연결된 세션은 끊기지 않습니다(대상 역할의 현재 세션 2개)", message)
        self.assertIn("[수동] albatross_app: 현재 접속 세션 4개. 사용 중인 계정이라 --role albatross_app 로 "
                      "직접 지정해야 잠급니다.", message)
        self.assertIn("사용 중이라 잠그지 않은 역할 1개: albatross_app", message)
        self.assertNotIn("albatross_app", " ".join(report["plan"]))
        self.assertEqual((report["consent_required"], report["consent_flag"]), (True, CONSENT))

    def test_standby_is_skipped_before_planning(self):
        for code in ("D-02", "D-03"):
            with self.subTest(code=code):
                rc, report, _, passed = self.run_plan(code, self.LOCK, role="standby")
                self.assertEqual((rc, report["outcome"], report["reason_code"]), (0, "no_change", "standby_skipped"))
                self.assertIsNone(passed)
                self.assertEqual(report["plan"], [])

    def test_unknown_node_role_is_rejected(self):
        rc, report, _, _ = self.run_plan("D-02", self.LOCK, role="unknown")
        self.assertEqual((rc, report["outcome"]), (2, "rejected"))

    def test_plan_errors_map_to_exit_2(self):
        for code in ("D-02", "D-03"):
            for plan_rc, reason in ((2, "baseline_missing"), (4, "invalid_request")):
                with self.subTest(code=code, rc=plan_rc):
                    rc, report, _, _ = self.run_plan(code, rc=plan_rc, message="사유 메시지")
                    self.assertEqual((rc, report["outcome"], report["reason_code"]), (2, "rejected", reason))
                    self.assertIn("사유 메시지", report["message"])

    def test_d03_preview(self):
        plan = (r"target\tapp\t3\t-\t-\t만료일 없음\n"
                r"target\tsvc_long\t0\t2030-01-01 00:00:00.000000+00\t1000\t만료까지 1000일, 기준 90일 초과\n"
                r"ok\tsvc_ok\t0\t2027-01-01 00:00:00.000000+00\t20\t만료까지 20일\n"
                r"expired\tsvc_old\t0\t2026-01-01 00:00:00.000000+00\t-5\t이미 만료되어 다시 열지 않습니다\n"
                r"protected\tpostgres\t1\t-\t-\t기본 관리 역할 postgres\n"
                r"note\t-\t-\t-\t-\t복잡도 정책 passwordcheck가 shared_preload_libraries에 없습니다\n")
        rc, report, stderr, passed = self.run_plan("D-03", plan, args=("--role", "app"))
        self.assertEqual(rc, 0)
        self.assertEqual(passed, "-- app\n")
        self.assertEqual(report["plan"], [
            "app: VALID UNTIL 없음 -> 현재 시각 + max_password_days (만료일 없음)",
            "svc_long: VALID UNTIL 2030-01-01 00:00:00.000000+00 -> 현재 시각 + max_password_days "
            "(만료까지 1000일, 기준 90일 초과)"])
        self.assertIn('declare -a TARGETS=([0]="app" [1]="svc_long")', stderr)
        self.assertIn("[수동] svc_old: 이미 만료되어 다시 열지 않습니다", report["message"])
        self.assertIn("[수동] postgres: 보호 역할", report["message"])
        self.assertIn("[수동] 복잡도 정책 passwordcheck", report["message"])

    def test_role_option_requires_value(self):
        rc, report, _, _ = self.run_plan("D-02", self.LOCK, args=("--role",))
        self.assertEqual((rc, report["outcome"]), (2, "rejected"))


if __name__ == "__main__":
    unittest.main()
