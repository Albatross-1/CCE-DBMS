"""fix/D-XX-fix.sh의 --describe 계약과 권한 없는 실행의 거부 동작을 확인한다 (DB 접속 없음)."""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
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
    "D-05": ("manual", True, None),
    "D-06": ("manual", True, None),
    "D-07": ("manual", True, None),
    "D-08": ("auto", False, None),
    "D-09": ("manual", True, None),
    "D-10": ("manual", True, None),
    "D-11": ("manual", True, None),
    "D-12": ("manual", True, None),
    "D-13": ("manual", True, None),
    "D-14": ("auto", False, None),
    "D-15": ("manual", True, None),
    "D-16": ("manual", True, None),
    "D-17": ("manual", True, None),
    "D-18": ("manual", True, None),
    "D-19": ("manual", True, None),
    "D-20": ("manual", True, None),
    "D-21": ("manual", True, None),
    "D-22": ("manual", True, None),
    "D-23": ("manual", True, None),
    "D-24": ("manual", True, None),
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


class PythonOutsideSystemPathTest(unittest.TestCase):
    """python3가 /usr/local/bin에만 있는 환경(albatross-mgmt 콘솔 API 컨테이너)을 흉내 낸다.

    fix_common.sh가 PATH를 고정하므로 환경 변수만으로는 흉내 낼 수 없다. fix/를 임시 디렉터리에 복사하고
    고정 PATH의 각 경로 앞에 임시 루트를 붙인다. 경로 목록과 순서는 실제 파일의 값을 그대로 쓴다.
    """

    SYSTEM = ("/usr/sbin", "/usr/bin", "/sbin", "/bin")
    LOCAL = ("/usr/local/sbin", "/usr/local/bin")
    # python은 시스템 경로에 없고, DB 접속 명령은 어디에도 없다.
    HIDDEN = re.compile(r"python.*|psql|runuser|sudo")

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.directory = directory
        cls.root = Path(directory.name)
        for path in cls.SYSTEM + cls.LOCAL:
            (cls.root / path[1:]).mkdir(parents=True)
        for path in cls.SYSTEM:
            for tool in Path(path).iterdir():
                if not cls.HIDDEN.fullmatch(tool.name):
                    (cls.root / path[1:] / tool.name).symlink_to(tool)
        cls.add_python("/usr/local/bin")
        (cls.root / "fix").mkdir()
        for path in (ROOT / "fix").iterdir():
            if path.suffix in {".sh", ".py"}:
                (cls.root / "fix" / path.name).write_bytes(path.read_bytes())
        common = cls.root / "fix" / "fix_common.sh"
        text = common.read_text()
        cls.fixed_path, = re.findall(r"^export PATH=(\S+)$", text, re.M)
        faked = ":".join(str(cls.root) + path for path in cls.fixed_path.split(":"))
        common.write_text(text.replace("export PATH=" + cls.fixed_path, "export PATH=" + shlex.quote(faked)))

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    @classmethod
    def add_python(cls, path):
        """실행되면 자기 경로를 $PYTHON_TRACE에 남기는 python3를 둔다."""
        tool = cls.root / path[1:] / "python3"
        tool.write_text('#!/bin/sh\necho {} >> "$PYTHON_TRACE"\nexec {} "$@"\n'.format(path, shlex.quote(sys.executable)))
        tool.chmod(0o755)
        return tool

    def run_fix(self, name, *args):
        trace = self.root / "trace"
        trace.write_text("")
        env = {"PATH": ":".join(str(self.root) + path for path in self.LOCAL + self.SYSTEM),
               "LC_ALL": "C.UTF-8", "PYTHON_TRACE": str(trace)}
        # 콘솔과 같은 방식: 저장소 루트에서 /bin/bash fix/D-XX-fix.sh
        result = subprocess.run(["/bin/bash", "fix/" + name] + list(args), cwd=str(self.root), env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual((result.returncode, result.stderr.decode("utf-8")), (0, ""))
        return result.stdout.decode("utf-8"), trace.read_text().split()

    def test_system_paths_come_first(self):
        self.assertEqual(self.fixed_path.split(":"), list(self.SYSTEM + self.LOCAL))

    def test_every_describe_satisfies_the_console_contract(self):
        names = [script.name for script in scripts()]
        self.assertEqual(names, [code + "-fix.sh" for code in sorted(EXPECTED)])
        for name in names:
            with self.subTest(script=name):
                output, used = self.run_fix(name, "--describe")
                self.assertEqual(used, ["/usr/local/bin"])
                self.assert_console_contract(json.loads(output), name[:4])

    def test_contract_version_needs_no_python(self):
        for script in scripts():
            with self.subTest(script=script.name):
                self.assertEqual(self.run_fix(script.name, "--contract-version"), ("2\n", []))

    def test_system_python_is_preferred(self):
        self.addCleanup(self.add_python("/usr/bin").unlink)
        _, used = self.run_fix("D-08-fix.sh", "--describe")
        self.assertEqual(used, ["/usr/bin"])

    def assert_console_contract(self, document, code):
        """albatross-mgmt ansible/audit/files/cce_fix_snapshot.py의 describe()·validate_guide()와 같은 조건."""
        self.assertEqual((document["schema_version"], document["contract_version"], document["code"]), (1, 2, code))
        self.assertIn(document["mode"], ("auto", "manual"))
        for key in ("title", "description", "impact"):
            self.assertIsInstance(document[key], str)
            self.assertTrue(document[key].strip(), key)
        self.assertIs(type(document["requires_consent"]), bool)
        if document["requires_consent"]:
            self.assertIn(document["consent_flag"], (CONSENT, "--accept-shadow-group-impact"))
        else:
            self.assertIsNone(document["consent_flag"])
        self.assertIsInstance(document["inputs"], list)
        for item in document["inputs"]:
            self.assertIs(type(item["required"]), bool)
            self.assertIn("example", item)
            for key in ("name", "format", "description"):
                self.assertTrue(isinstance(item[key], str) and item[key], key)
        guide_only = document.get("guide_only", False)
        self.assertIs(type(guide_only), bool)
        if guide_only:
            self.assert_console_guide(document)
            return
        self.assertNotIn("platform_commands", document)
        script = "fix/{}-fix.sh".format(code)
        command = ["sudo", script, "--apply"]
        if document["consent_flag"]:
            command.append(document["consent_flag"])
        for item in document["inputs"]:
            if item["required"]:
                command.extend(["--" + item["name"], "<{}>".format(item["name"])])
        self.assertEqual(document["command_template"], command)
        self.assertEqual(document["rollback_command"], ["sudo", script, "--rollback", "--backup-id", "<backup_id>"])

    def assert_console_guide(self, document):
        self.assertEqual((document["mode"], document["requires_consent"]), ("manual", False))
        variants = document.get("platform_commands", [])
        self.assertIsInstance(variants, list)
        platforms = [variant["platform"] for variant in variants]
        self.assertTrue(all(isinstance(name, str) and name.strip() for name in platforms))
        self.assertEqual(len(platforms), len(set(platforms)))
        placeholders = set()
        for variant in [document] + variants:
            for key in ("command_template", "rollback_command"):
                argv = variant[key]
                self.assertTrue(isinstance(argv, list) and argv)
                for arg in argv:
                    self.assertTrue(isinstance(arg, str) and arg.strip())
                    self.assertNotRegex(arg, r"[\r\n\0]")
                placeholders.update(re.findall(r"<([^<>]+)>", " ".join(argv)))
        names = [item["name"] for item in document["inputs"]]
        self.assertEqual(sorted(names), sorted(placeholders))


GUIDES = ["D-01", "D-04", "D-06", "D-10", "D-11", "D-20", "D-25"]
ALL_GUIDES = sorted(code for code, (_, guide_only, _) in EXPECTED.items() if guide_only)
PSQL = ["sudo", "runuser", "-u", "postgres", "--", "psql", "-h", "/var/run/postgresql"]
PATRONICTL = ["sudo", "/opt/albatross-patroni/bin/patronictl", "-c", "/etc/albatross/db-ha/patroni.yml"]


class GuideOnlyTest(unittest.TestCase):
    """수동 안내 7개: --describe만 정보를 주고 실행 요청은 DB에 접속하지 않고 종료 코드 2."""

    def script(self, code):
        return ROOT / "fix" / (code + "-fix.sh")

    def describe(self, code):
        return json.loads(run(self.script(code), "--describe").stdout)

    def commands(self, report):
        for variant in [report] + report.get("platform_commands", []):
            for key in ("command_template", "rollback_command"):
                yield variant.get("platform", "기본"), key, variant[key]

    def test_all_guides_exist(self):
        self.assertEqual(GUIDES, ["D-01", "D-04", "D-06", "D-10", "D-11", "D-20", "D-25"])
        self.assertEqual(len(ALL_GUIDES), 21)
        for code in ALL_GUIDES:
            self.assertTrue(self.script(code).is_file(), code)

    def test_operations_exit_2_without_touching_postgresql(self):
        with tempfile.TemporaryDirectory() as directory:
            # 접속을 시도하면 남는 흔적. fix_common.sh가 PATH를 고정하므로 BASH_ENV 대신 함수로 가로챈다.
            trace = Path(directory) / "called"
            env = dict(os.environ, TRACE=str(trace))
            hook = ('runuser() { echo runuser >> "$TRACE"; return 99; }; psql() { echo psql >> "$TRACE"; return 99; }; '
                    'export -f runuser psql; exec bash "$0" "$@"')
            for code in ALL_GUIDES:
                for args in (("--apply",), ("--dry-run",), (), ("--apply", "--accept-access-impact"),
                             ("--rollback", "--backup-id", "20261212T000000Z.abcdefgh")):
                    with self.subTest(code=code, args=args):
                        result = subprocess.run(["bash", "-c", hook, str(self.script(code))] + list(args),
                                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                                universal_newlines=True, stdin=subprocess.DEVNULL, env=env)
                        self.assertEqual(result.returncode, 2, result.stderr)
                        report = json.loads(result.stdout)
                        self.assertEqual((report["outcome"], report["reason_code"]), ("rejected", "manual_action_required"))
                        self.assertFalse(report["changed"])
                        self.assertIn("--describe", report["message"])
            self.assertFalse(trace.exists())
        for code in ALL_GUIDES:
            text = self.script(code).read_text()
            self.assertNotIn("fix_pg.sh", text)
            self.assertNotIn("fix_option", text)

    def test_database_and_patroni_commands_use_fixed_entry_points(self):
        for code in GUIDES:
            for platform, key, command in self.commands(self.describe(code)):
                with self.subTest(code=code, platform=platform, key=key):
                    if "psql" in command:
                        self.assertEqual(command[:len(PSQL)], PSQL)
                        rest = command[len(PSQL):]
                        if rest[0] == "-d":
                            rest = rest[2:]
                        self.assertEqual((len(rest), rest[0]), (2, "-c"))
                    elif any("patronictl" in arg for arg in command):
                        self.assertEqual(command[:len(PATRONICTL)], PATRONICTL)
                    else:
                        self.assertIn(command[1], {"apt-get", "dnf"})

    def test_no_secret_values_in_commands(self):
        for code in GUIDES:
            for platform, key, command in self.commands(self.describe(code)):
                text = " ".join(command)
                with self.subTest(code=code, platform=platform, key=key):
                    self.assertNotRegex(text, r"(?i)password\s+'")
                    self.assertNotRegex(text, r"(?i)PGPASSWORD|--password|-W\b")
                    if "PASSWORD" in text.upper():
                        self.assertRegex(text, r"\\password <?\w|PASSWORD NULL")

    def test_item_specific_guidance(self):
        d01, d04, d06, d10, d11, d20, d25 = (self.describe(code) for code in GUIDES)
        self.assertEqual(d01["command_template"][-1], "\\password postgres")
        self.assertIn("NOLOGIN", d01["impact"])
        self.assertIn("Patroni가", d01["impact"])
        self.assertIn("superuser 비밀번호", d01["impact"])
        self.assertIn("역할 변경은 복제되므로 \\password는 primary에서 한 번만 실행합니다. "
                      "standby는 읽기 전용이라 실패합니다", d01["description"] + d01["impact"])
        self.assertIn("edit-config", [arg for _, _, c in self.commands(d01) for arg in c])
        self.assertEqual(d04["command_template"][-1], "ALTER ROLE <role> NOSUPERUSER")
        self.assertEqual(d04["rollback_command"][-1], "ALTER ROLE <role> SUPERUSER")
        fixes = {c[-1] for _, key, c in self.commands(d04) if key == "command_template"}
        self.assertTrue({"ALTER ROLE <role> NOCREATEROLE", "ALTER ROLE <role> NOCREATEDB"} <= fixes)
        self.assertIn("postgres와 albatross_replicator는 대상이 아닙니다", d04["description"])
        self.assertEqual(d06["command_template"][-1], "GRANT <shared-role> TO <person>")
        self.assertEqual(d06["rollback_command"][-1], "REVOKE <shared-role> FROM <person>")
        self.assertIn("albatross_app은 서비스 계정", d06["description"])
        self.assertIn("ALTER SYSTEM으로 바꿔도 적용되지 않습니다", d10["description"])
        self.assertIn("복제가 끊깁니다", d10["impact"])
        self.assertIn("cce_remediation_requirements.json은 D-10에 postgresql_setting과 managed_block을 허용하지만 "
                      "Patroni 환경에서는 둘 다 쓸 수 없어 이 스크립트는 수동 안내로 둡니다", d10["impact"])
        self.assertNotIn("수동 항목으로 두며", d10["impact"])
        self.assertEqual(d10["rollback_command"][-2:], ["--replace", "<saved-config>"])
        self.assertEqual(d11["command_template"][-1], "REVOKE SELECT ON pg_catalog.<table> FROM <role>")
        self.assertEqual(d11["rollback_command"][-1], "GRANT SELECT ON pg_catalog.<table> TO <role>")
        self.assertIn("[주의]", d11["impact"])
        self.assertIn("REASSIGN OWNED BY <role> TO <owner>", [c[-1] for _, _, c in self.commands(d20)])
        self.assertIn("되돌리기 어렵습니다", d20["impact"])
        self.assertIn("마이그레이션", d20["impact"])
        platforms = {item["platform"]: item for item in d25["platform_commands"]}
        self.assertEqual(platforms["Ubuntu (apt)"]["command_template"][1], "apt-get")
        self.assertEqual(platforms["Amazon Linux 2023 (dnf)"]["command_template"][1], "dnf")
        self.assertIn("switchover", d25["command_template"])
        self.assertIn("Amazon Linux 2023은 저장소가 릴리스 버전에 고정되어 있어, 새 마이너 버전이 안 보이면 "
                      "dnf check-release-update로 확인한 뒤 dnf upgrade --releasever=latest로 올립니다", d25["description"])
        latest = platforms["Amazon Linux 2023 (dnf, 최신 릴리스 저장소)"]["command_template"]
        self.assertEqual(latest[:4], ["sudo", "dnf", "upgrade", "--releasever=latest"])
        self.assertNotIn("--releasever=latest", platforms["Amazon Linux 2023 (dnf)"]["command_template"])
        self.assertIn("저장소에 이전 버전이 남아 있지 않으면 다운그레이드 롤백이 안 될 수 있으니, 업데이트 전에 현재 패키지 파일을 "
                      "보관하세요(apt: /var/cache/apt/archives, dnf: dnf download)", d25["impact"])
        order = [d25["description"].index(word) for word in ("standby마다", "switchover", "남은 노드")]
        self.assertEqual(order, sorted(order))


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
