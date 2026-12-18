"""12개 check 결과의 observations·verdict_reason 형식을 확인한다 (DB 접속 없음).

각 check의 파이썬 본문을 불러와 query()만 가짜로 바꾸고 report()를 실행한다.
"""
import io
import json
import os
import pwd
import re
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CODES = ("D-01", "D-02", "D-03", "D-04", "D-06", "D-08", "D-10", "D-11", "D-14", "D-20", "D-25", "D-26")
FIELDS = {"target", "current", "expected", "ok", "note", "decisive"}
# 결과에 절대 나오면 안 되는 값. 가짜 DB 응답과 기준값에 일부러 섞어 둔다.
SECRETS = ("SCRAM-SHA-256$4096:", "md5" + "0" * 32, "hunter2SECRET", "postgresql://", "-----BEGIN")
SCRAM = "SCRAM-SHA-256$4096:c2FsdA==$c3RvcmVk:c2VydmVy"
COMMON = re.compile(r"# >>> observations 공통.*?# <<< observations 공통\n", re.S)


def load(code, root=ROOT):
    """셸 스크립트 안의 파이썬 본문을 마지막 실행 줄만 빼고 불러온다."""
    text = (root / "check" / (code + ".sh")).read_text(encoding="utf-8")
    body = text.split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    source, separator, rest = body.rpartition("sys.exit(report())")
    assert separator and not rest.strip()
    namespace = {"__name__": "check_" + code}
    exec(compile(source, str(root / "check" / (code + ".sh")), "exec"), namespace)
    return namespace


def run(code, baseline, respond, root=ROOT, prepare=None):
    """respond(statement, database)가 psql 출력 문자열을 돌려준다. (종료 코드, 결과 JSON)을 돌려준다."""
    namespace = load(code, root)
    namespace["query"] = lambda statement, database="postgres": respond(statement, database)
    if prepare:
        prepare(namespace)
    output = io.StringIO()
    environment = {"ALBATROSS_CCE_BASELINE": json.dumps(baseline or {})}
    with mock.patch.dict(os.environ, environment), redirect_stdout(output):
        rc = namespace["report"]()
    return rc, json.loads(output.getvalue())


def fixed(value):
    text = value if isinstance(value, str) else json.dumps(value)
    return lambda statement, database="postgres": text


def roles(*names, protected=()):
    return [{"name": name, "protected": name in protected} for name in names]


def per_database(databases, answers):
    """D-11·D-20: DB 목록 조회와 DB별 조회에 각각 답한다."""
    def respond(statement, database="postgres"):
        if "FROM pg_database" in statement:
            return json.dumps(databases)
        return json.dumps(answers.get(database, []))
    return respond


def hba(line, address, method="scram-sha-256", netmask=None, kind="host", database=("all",), user=("all",)):
    return {"line": line, "address": address, "netmask": netmask, "method": method, "type": kind,
            "database": list(database), "user": list(user), "password": "hunter2SECRET"}


def settings(**values):
    def respond(statement, database="postgres"):
        keys = re.findall(r"current_setting\('([a-z_][a-z0-9_.]*)', true\)", statement)
        return json.dumps({key: values.get(key) for key in keys})
    return respond


D03_POLICY = {"D-03": {"max_password_days": 90, "complexity": "passwordcheck"}}
D04_POLICY = {"D-04": {"allowed": {"superuser": ["postgres"], "createrole": [], "createdb": [],
                                   "replication": ["postgres", "replicator"], "bypassrls": []}}}
D26_POLICY = {"D-26": {"required_settings": {"log_connections": "on", "log_statement": "ddl"}}}


def d03(*entries, preload="passwordcheck", rules=0):
    return fixed({"database_role": "writer", "database_cluster_id": "7412345678901234567",
                  "roles": [{"name": name, "days": days, "protected": name == "postgres",
                             "rolpassword": SCRAM} for name, days in entries],
                  "preload": preload, "password_rules": rules})


def d04(*entries):
    attributes = ("superuser", "createrole", "createdb", "replication", "bypassrls")
    return fixed([dict({attr: attr in granted for attr in attributes}, name=name) for name, granted in entries])


def d10(listen, *rules):
    return fixed({"listen": listen, "rules": list(rules)})


# (이름, 기준값, 응답, 기대 상태). D-14는 파일이 필요해서 따로 만든다.
SCENARIOS = {
    "D-01": [
        ("absent", None, fixed({"present": 0, "login": False, "password": False, "trust": 0}), "pass"),
        ("nologin", None, fixed({"present": 1, "login": False, "password": True, "trust": 0}), "pass"),
        ("weak", None, fixed({"present": 1, "login": True, "password": False, "trust": 2,
                              "rolpassword": SCRAM}), "fail"),
        ("trust_only", None, fixed({"present": 1, "login": True, "password": True, "trust": 1}), "fail"),
        ("secured", None, fixed({"present": 1, "login": True, "password": True, "trust": 0}), "pass"),
    ],
    "D-02": [
        ("allowed", {"D-02": {"allowed_roles": ["postgres", "app"]}},
         fixed(roles("app", "postgres", protected={"postgres"})), "pass"),
        ("extra", {"D-02": {"allowed_roles": ["postgres"]}},
         fixed(roles("intruder", "postgres", "replicator", protected={"postgres", "replicator"})), "fail"),
        ("no_baseline", None, fixed(roles("app", "postgres")), "unknown"),
        ("empty", {"D-02": {"allowed_roles": []}}, fixed([]), "pass"),
        ("many", {"D-02": {"allowed_roles": ["postgres"]}},
         fixed(roles(*["user%02d" % number for number in range(45)], "postgres")), "fail"),
    ],
    "D-03": [
        ("pass", D03_POLICY, d03(("app", 30), ("postgres", 60)), "pass"),
        ("fail", D03_POLICY, d03(("app", None), ("old", 400), ("postgres", 10), preload=""), "fail"),
        ("no_baseline", None, d03(("app", None)), "unknown"),
        ("external", {"D-03": {"max_password_days": 90, "complexity": "external"}},
         d03(("app", 30), rules=2), "fail"),
        ("many", D03_POLICY, d03(*[("svc%02d" % number, None) for number in range(40)]), "fail"),
    ],
    "D-04": [
        ("pass", D04_POLICY, d04(("postgres", {"superuser", "replication"}), ("replicator", {"replication"})), "pass"),
        ("fail", D04_POLICY, d04(("postgres", {"superuser"}), ("operator", {"createrole", "createdb"})), "fail"),
        ("no_baseline", None, d04(("postgres", {"superuser"})), "unknown"),
        ("none", D04_POLICY, d04(), "pass"),
    ],
    "D-06": [
        ("remote", None, fixed({"roles": ["app", "postgres"], "postgres_clients": ["10.0.0.5", "127.0.0.1"]}), "fail"),
        ("no_baseline", None, fixed({"roles": ["app", "postgres"], "postgres_clients": ["127.0.0.1"]}), "unknown"),
        ("unassigned", {"D-06": {"account_owners": {"postgres": "DBA"}}},
         fixed({"roles": ["app", "postgres"], "postgres_clients": []}), "fail"),
        ("pass", {"D-06": {"account_owners": {"postgres": "DBA", "app": "FastAPI 서비스"}}},
         fixed({"roles": ["app", "postgres"], "postgres_clients": []}), "pass"),
    ],
    "D-08": [
        ("pass", None, fixed("scram-sha-256|0"), "pass"),
        ("md5", None, fixed("md5|3"), "fail"),
        ("legacy", None, fixed("scram-sha-256|2"), "fail"),
        ("error_garbage", None, fixed("oops"), "unknown"),
    ],
    "D-10": [
        ("local", None, d10("localhost", hba(1, "10.0.0.0", netmask="255.255.0.0")), "pass"),
        ("trust", None, d10("*", hba(1, "127.0.0.1", "trust", "255.255.255.255"),
                             hba(2, "10.0.0.0/8", "trust")), "fail"),
        ("no_baseline", None, d10("*", hba(1, "127.0.0.1/32"), hba(2, "10.0.0.0/16"),
                                  hba(3, "0.0.0.0/0", database=("app",), user=("app",))), "unknown"),
        ("outside", {"D-10": {"allowed_cidrs": ["10.0.0.0/16"]}},
         d10("*", hba(1, "10.0.1.0/24"), hba(2, "0.0.0.0/0"), hba(3, "samenet")), "fail"),
        ("inside", {"D-10": {"allowed_cidrs": ["10.0.0.0/16"]}},
         d10("*", hba(1, "10.0.1.0/24", kind="hostssl", user=("app",)), hba(2, "samehost")), "pass"),
        ("many", {"D-10": {"allowed_cidrs": ["10.0.0.0/16"]}},
         d10("*", *[hba(line, "192.168.%d.0/24" % line) for line in range(1, 41)]), "fail"),
    ],
    "D-11": [
        ("fail", {"D-11": {"dba_roles": ["dba"]}}, per_database(["app", "postgres"], {"app": ["PUBLIC", "dba"]}), "fail"),
        ("pass", None, per_database(["app", "postgres"], {}), "pass"),
        ("skipped", None, per_database(["postgres", "bad name"], {}), "unknown"),
        ("many", None, per_database(["db%02d" % number for number in range(20)],
                                    {"db%02d" % number: ["reader"] for number in range(20)}), "fail"),
    ],
    "D-20": [
        ("fail", {"D-20": {"allowed_owners": ["admin"]}}, per_database(["app"], {"app": ["admin", "app"]}), "fail"),
        ("pass", {"D-20": {"allowed_owners": ["admin"]}}, per_database(["app", "postgres"], {"app": ["admin"]}), "pass"),
        ("skipped", None, per_database(["app", "bad name"], {}), "unknown"),
    ],
    "D-25": [
        ("pass", {"D-25": {"minimum_version_num": {"16": 160004}}},
         fixed({"num": "160004", "text": "16.4 (Debian 16.4-1.pgdg120+2)"}), "pass"),
        ("fail", {"D-25": {"minimum_version_num": {"16": 160011}}}, fixed({"num": "160004", "text": "16.4"}), "fail"),
        ("no_baseline", None, fixed({"num": "160004", "text": "16.4"}), "unknown"),
    ],
    "D-26": [
        ("pass", D26_POLICY, settings(logging_collector="on", log_connections="on",
                                      log_disconnections="off", log_statement="ddl"), "pass"),
        ("collector_off", D26_POLICY, settings(logging_collector="off", log_connections="on",
                                               log_statement="ddl"), "fail"),
        ("different", D26_POLICY, settings(logging_collector="on", log_connections="off",
                                           log_statement="none"), "fail"),
        ("no_policy", None, settings(logging_collector="on"), "pass"),
        ("secret_setting", {"D-26": {"required_settings": {"primary_conninfo": "user=a password=hunter2SECRET"}}},
         settings(logging_collector="on", primary_conninfo="host=db password=hunter2SECRET"), "fail"),
        ("many", {"D-26": {"required_settings": {"x.setting_%02d" % number: "on" for number in range(40)}}},
         settings(logging_collector="on"), "fail"),
    ],
}


class D14Files:
    """D-14용 임시 데이터 디렉터리. 파일별 권한을 받아 만든다."""

    def __init__(self, modes, logs=(), collector="on", extra=()):
        self.directory = tempfile.TemporaryDirectory()
        root = Path(self.directory.name)
        (root / "log").mkdir()
        self.paths = {}
        for name, mode in modes.items():
            path = root / name
            path.write_text("-----BEGIN PRIVATE KEY-----\nhunter2SECRET\n" if name.endswith(".key") else "x\n")
            path.chmod(mode)
            self.paths[name] = str(path)
        for index, mode in enumerate(logs):
            path = root / "log" / ("postgresql-%02d.log" % index)
            path.write_text("password=hunter2SECRET\n")
            path.chmod(mode)
        self.data = {"config": self.paths["postgresql.conf"], "hba": self.paths["pg_hba.conf"],
                     "ident": self.paths["pg_ident.conf"],
                     "included": [self.paths[name] for name in extra] + [self.paths["postgresql.conf"]],
                     "config_error": False, "data": str(root), "log_dir": "log", "collector": collector}
        self.home = root

    def respond(self, statement, database="postgres"):
        return json.dumps(self.data)

    def prepare(self, namespace):
        account = SimpleNamespace(pw_uid=os.getuid(), pw_dir=str(self.home))
        namespace["pwd"] = SimpleNamespace(getpwnam=lambda name: account, getpwuid=pwd.getpwuid)

    def close(self):
        self.directory.cleanup()


D14_CASES = [
    ("pass", dict(modes={"postgresql.conf": 0o600, "pg_hba.conf": 0o640, "pg_ident.conf": 0o600,
                         "server.key": 0o600}, logs=(0o600,), extra=("server.key",)), "pass"),
    ("fail", dict(modes={"postgresql.conf": 0o600, "pg_hba.conf": 0o644, "pg_ident.conf": 0o666},
                  logs=(0o600,)), "fail"),
    ("collector_off", dict(modes={"postgresql.conf": 0o600, "pg_hba.conf": 0o600, "pg_ident.conf": 0o600},
                           collector="off"), "unknown"),
    ("many_logs", dict(modes={"postgresql.conf": 0o600, "pg_hba.conf": 0o600, "pg_ident.conf": 0o600},
                       logs=(0o644,) * 40), "fail"),
]


def all_runs(root=ROOT):
    """(항목, 이름, 기대 상태, 종료 코드, 결과)를 모두 실행해 돌려준다."""
    for code, cases in SCENARIOS.items():
        for name, baseline, respond, status in cases:
            rc, report = run(code, baseline, respond, root)
            yield code, name, status, rc, report
    for name, options, status in D14_CASES:
        files = D14Files(**options)
        try:
            rc, report = run("D-14", None, files.respond, root, files.prepare)
            yield "D-14", name, status, rc, report
        finally:
            files.close()


def token(text, target):
    """대상 이름이 다른 ASCII 이름의 일부가 아니라 따로 쓰였는지 본다."""
    return re.search(r"(?<![A-Za-z0-9_./:-])" + re.escape(target) + r"(?![A-Za-z0-9_./:-])", text) is not None


class ObservationContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = list(all_runs())

    def test_every_code_has_scenarios_for_each_status(self):
        seen = {code: {status for found, _, status, _, _ in self.runs if found == code} for code in CODES}
        for code in CODES:
            with self.subTest(code=code):
                self.assertLessEqual({"pass", "fail"}, seen[code])

    def test_status_and_exit_code_match_scenario(self):
        for code, name, status, rc, report in self.runs:
            with self.subTest(code=code, case=name):
                self.assertEqual(report["status"], status)
                self.assertEqual(rc, {"pass": 0, "fail": 1, "unknown": 2}[status])
                self.assertEqual((report["schema_version"], report["code"]), (1, code))
                self.assertIsInstance(report["evidence"], str)

    def test_d03_reports_live_role_and_cluster_identity(self):
        d03_reports = [report for code, _, _, _, report in self.runs if code == "D-03"]
        self.assertTrue(d03_reports)
        for report in d03_reports:
            self.assertEqual(report["database_role"], "writer")
            self.assertEqual(report["database_cluster_id"], "7412345678901234567")

    def test_observation_format_and_limits(self):
        for code, name, _, _, report in self.runs:
            with self.subTest(code=code, case=name):
                rows = report["observations"]
                self.assertIsInstance(rows, list)
                if name.startswith("error"):
                    self.assertEqual(rows, [])
                    continue
                self.assertTrue(rows, "observations가 비어 있습니다.")
                self.assertLessEqual(len(rows), 30)
                for row in rows:
                    self.assertEqual(set(row), FIELDS)
                    for key in ("target", "current", "note"):
                        self.assertIsInstance(row[key], str)
                        self.assertLessEqual(len(row[key]), 200)
                    self.assertTrue(row["expected"] is None or isinstance(row["expected"], str))
                    self.assertLessEqual(len(row["expected"] or ""), 200)
                    self.assertIn(row["ok"], (True, False, None))
                    self.assertIsInstance(row["decisive"], bool)
                self.assertTrue(any(row["decisive"] for row in rows), "decisive=true 행이 없습니다.")

    def test_truncated_list_ends_with_marker(self):
        truncated = [(code, name, report) for code, name, _, _, report in self.runs if name.startswith("many")]
        self.assertEqual({code for code, _, _ in truncated}, {"D-02", "D-03", "D-10", "D-11", "D-14", "D-26"})
        for code, name, report in truncated:
            with self.subTest(code=code, case=name):
                rows = report["observations"]
                self.assertEqual(len(rows), 30)
                self.assertEqual(rows[-1]["target"], "(생략)")
                self.assertRegex(rows[-1]["current"], r"^\d+개 더 있음$")
                self.assertFalse(rows[-1]["decisive"])
                self.assertTrue(all(row["target"] != "(생략)" for row in rows[:-1]))

    def test_decisive_rows_come_first(self):
        for code, name, _, _, report in self.runs:
            with self.subTest(code=code, case=name):
                flags = [row["decisive"] for row in report["observations"]]
                self.assertEqual(flags, sorted(flags, reverse=True))

    def test_verdict_reason_is_one_sentence(self):
        for code, name, status, _, report in self.runs:
            with self.subTest(code=code, case=name):
                reason = report["verdict_reason"]
                self.assertIsInstance(reason, str)
                self.assertLessEqual(len(reason), 1024)
                self.assertTrue(reason.endswith("."), reason)
                self.assertEqual(reason.count("니다."), 1, reason)
                ending = {"pass": "양호입니다.", "fail": "취약입니다."}.get(status)
                if ending:
                    self.assertIn(ending.rstrip("."), reason)

    def test_reason_names_only_decisive_targets(self):
        for code, name, _, _, report in self.runs:
            if name.startswith("error"):
                continue
            with self.subTest(code=code, case=name):
                reason = report["verdict_reason"]
                decisive = sorted({row["target"] for row in report["observations"] if row["decisive"]},
                                  key=len, reverse=True)
                rest = reason
                for target in decisive:
                    rest = rest.replace(target, " ")
                for row in report["observations"]:
                    if not row["decisive"] and row["target"] != "(생략)":
                        self.assertFalse(token(rest, row["target"]),
                                         "decisive가 아닌 {}이(가) 이유에 나옵니다: {}".format(row["target"], reason))
                self.assertTrue(any(target in reason for target in decisive),
                                "이유에 decisive 대상이 하나도 없습니다: " + reason)

    def test_unknown_reason_says_what_to_do(self):
        for code, name, status, _, report in self.runs:
            if status != "unknown":
                continue
            with self.subTest(code=code, case=name):
                reason = report["verdict_reason"]
                self.assertIn("사람이", reason)
                if name == "no_baseline":
                    self.assertRegex(reason, re.escape(code) + r"\.[a-z_]+.*지정하면 자동 판정됩니다")
                    rows = [row for row in report["observations"] if row["target"].startswith("기준값 " + code)]
                    self.assertTrue(rows and rows[0]["decisive"] and rows[0]["current"] == "미지정")
                    facts = [row for row in report["observations"] if not row["target"].startswith("기준값 ")]
                    self.assertTrue(all(row["ok"] is None for row in facts if row["decisive"]))

    def test_no_secret_values_in_output(self):
        for code, name, _, _, report in self.runs:
            with self.subTest(code=code, case=name):
                text = json.dumps({"evidence": report["evidence"], "observations": report["observations"],
                                   "verdict_reason": report["verdict_reason"]}, ensure_ascii=False)
                for secret in SECRETS:
                    self.assertNotIn(secret, text)

    def test_reason_particles_read_naturally(self):
        """영문으로 끝나는 이름 바로 뒤에 받침을 가정한 조사를 붙이지 않는다."""
        bare = re.compile(r"[A-Za-z_](이|가|을|를|은|는|과|와|으로|로|이라|라|이고)(?=[ ,.])")
        # 읽는 소리가 정해진 고정 문구(스크램이, 디비에이가)는 그대로 둔다.
        fixed_phrases = ("SCRAM이 아닌", "DBA가 아닌")
        for code, name, _, _, report in self.runs:
            with self.subTest(code=code, case=name):
                reason = report["verdict_reason"]
                for phrase in fixed_phrases:
                    reason = reason.replace(phrase, "")
                self.assertIsNone(bare.search(reason), report["verdict_reason"])

    def test_josa_helper(self):
        josa = load("D-25")["josa"]
        cases = [("기준값 D-25.minimum_version_num.16", "이/가", "기준값 D-25.minimum_version_num.16이"),
                 ("server_version_num 160004", "이/가", "server_version_num 160004가"),
                 ("pg_hba 줄 10", "이/가", "pg_hba 줄 10이"), ("pg_hba 줄 2", "이/가", "pg_hba 줄 2가"),
                 ("app, svc 외 3개", "이/가", "app, svc 외 3개가"),
                 ("postgres 적용 trust 규칙", "이/가", "postgres 적용 trust 규칙이"),
                 ("비밀번호 방식 원격 규칙(pg_hba)", "이/가", "비밀번호 방식 원격 규칙(pg_hba)이"),
                 ("server_version 16.16 (Debian 16.16-1.pgdg13+1)", "이/가",
                  "server_version 16.16 (Debian 16.16-1.pgdg13+1)이"),
                 ("기준값 D-02.allowed_roles", "이/가", "기준값 D-02.allowed_roles(이)가"),
                 ("app, postgres", "을/를", "app, postgres을(를)"),
                 ("operator(createdb)", "이/가", "operator(createdb)(이)가")]
        for word, pair, expected in cases:
            with self.subTest(word=word):
                self.assertEqual(josa(word, pair), expected)

    def test_reason_fits_mgmt_limit_with_longest_names(self):
        """albatross-mgmt는 verdict_reason을 600자에서 자른다. 이름이 길어도 문장이 잘리지 않아야 한다."""
        long = ["r%d" % number + "x" * 297 for number in range(5)]
        dbs = ["d%d" % number + "y" * 61 for number in range(5)]
        cases = [
            ("D-02", {"D-02": {"allowed_roles": []}}, fixed(roles(*long))),
            ("D-02", None, fixed(roles(*long))),
            ("D-03", D03_POLICY, d03(*[(name, None) for name in long], preload="")),
            ("D-03", None, d03(*[(name, None) for name in long])),
            ("D-04", D04_POLICY, d04(*[(name, {"createrole", "createdb"}) for name in long])),
            ("D-04", None, d04(*[(name, {"superuser"}) for name in long])),
            ("D-06", {"D-06": {"account_owners": {"postgres": "DBA"}}},
             fixed({"roles": long, "postgres_clients": []})),
            ("D-06", None, fixed({"roles": long, "postgres_clients": []})),
            ("D-06", {"D-06": {"account_owners": {name: "x" * 300 for name in long}}},
             fixed({"roles": long, "postgres_clients": []})),
            ("D-11", None, per_database(dbs, {name: long for name in dbs})),
            ("D-11", None, per_database(dbs, {})),
            ("D-20", None, per_database(dbs, {name: long for name in dbs})),
            ("D-20", None, per_database(dbs, {})),
            ("D-25", None, fixed({"num": "160004", "text": "16.4 " + "z" * 400})),
            ("D-26", {"D-26": {"required_settings": {"x." + "s%d" % number + "_" * 59: "on"
                                                     for number in range(5)}}}, settings(logging_collector="on")),
        ]
        for code, baseline, respond in cases:
            with self.subTest(code=code, baseline=bool(baseline)):
                _, report = run(code, baseline, respond)
                reason = report["verdict_reason"]
                self.assertLessEqual(len(reason), 600)
                self.assertTrue(reason.endswith("니다."), reason)
                decisive = [row["target"] for row in report["observations"] if row["decisive"]]
                self.assertTrue(any(target in reason for target in decisive))
        names = ["n%d" % number + "/" * 150 + ".log" for number in range(4)]
        files = D14Files(modes={"postgresql.conf": 0o600, "pg_hba.conf": 0o600, "pg_ident.conf": 0o600,
                                **{name.replace("/", "p"): 0o644 for name in names}},
                         extra=[name.replace("/", "p") for name in names])
        try:
            for mode in (0o644, 0o600):
                for name in names:
                    os.chmod(files.paths[name.replace("/", "p")], mode)
                _, report = run("D-14", None, files.respond, prepare=files.prepare)
                with self.subTest(code="D-14", mode=oct(mode)):
                    self.assertLessEqual(len(report["verdict_reason"]), 600)
                    self.assertTrue(report["verdict_reason"].endswith("니다."))
        finally:
            files.close()

    def test_reason_limit_constant_matches_mgmt(self):
        for code in CODES:
            with self.subTest(code=code):
                self.assertEqual(load(code)["REASON_TEXT"], 600)

    def test_long_names_are_clipped(self):
        long_name = "r" * 300
        _, report = run("D-02", {"D-02": {"allowed_roles": []}}, fixed(roles(long_name)))
        row = report["observations"][0]
        self.assertEqual(len(row["target"]), 200)
        self.assertTrue(row["target"].endswith("…"))
        self.assertIn(row["target"], report["verdict_reason"])

    def test_collection_error_has_empty_observations(self):
        def broken(statement, database="postgres"):
            raise ValueError("점검할 PostgreSQL 가동 클러스터를 하나로 특정하지 못했습니다.")
        for code in CODES:
            with self.subTest(code=code):
                rc, report = run(code, None, broken)
                self.assertEqual((rc, report["status"], report["observations"]), (2, "unknown", []))
                self.assertIn("원인: 점검할 PostgreSQL 가동 클러스터", report["verdict_reason"])

    def test_common_helper_is_identical_in_all_checks(self):
        blocks = {code: COMMON.findall((ROOT / "check" / (code + ".sh")).read_text(encoding="utf-8"))
                  for code in CODES}
        for code, found in blocks.items():
            self.assertEqual(len(found), 1, code)
        self.assertEqual(len({found[0] for found in blocks.values()}), 1)


class ObservationContentTest(unittest.TestCase):
    """항목별로 판정에 쓴 값이 observations에 들어가는지 본다."""

    @staticmethod
    def rows(report):
        return {row["target"]: row for row in report["observations"]}

    def test_d01_shows_password_presence_not_value(self):
        _, report = run("D-01", None, SCENARIOS["D-01"][2][2])
        rows = self.rows(report)
        self.assertEqual(rows["postgres 비밀번호"]["current"], "저장 안 됨(초기 상태)")
        self.assertEqual((rows["postgres 적용 trust 규칙"]["current"], rows["postgres 적용 trust 규칙"]["ok"]),
                         ("2건", False))
        self.assertTrue(rows["postgres 로그인"]["decisive"])

    def test_d02_marks_protected_roles(self):
        _, report = run("D-02", {"D-02": {"allowed_roles": ["postgres"]}},
                        fixed(roles("intruder", "replicator", protected={"replicator"})))
        rows = self.rows(report)
        self.assertEqual(rows["replicator"]["note"], "보호 역할(자동 조치 제외)")
        self.assertEqual((rows["intruder"]["ok"], rows["intruder"]["decisive"]), (False, True))

    def test_d03_rows_per_role_and_complexity(self):
        _, report = run("D-03", D03_POLICY, SCENARIOS["D-03"][1][2])
        rows = self.rows(report)
        self.assertEqual(rows["app"]["current"], "만료일 미설정")
        self.assertEqual(rows["old"]["current"], "400일 후 만료")
        self.assertEqual((rows["postgres"]["ok"], rows["postgres"]["note"]), (True, "보호 역할(자동 조치 제외)"))
        self.assertEqual((rows["shared_preload_libraries"]["current"], rows["shared_preload_libraries"]["ok"]),
                         ("(비어 있음)", False))
        self.assertIn("재시작", rows["shared_preload_libraries"]["note"])

    def test_d04_rows_per_attribute(self):
        _, report = run("D-04", D04_POLICY, SCENARIOS["D-04"][1][2])
        rows = self.rows(report)
        self.assertEqual(rows["operator(createrole)"]["expected"], "허용 목록 allowed.createrole에 있음")
        self.assertFalse(rows["operator(createdb)"]["ok"])
        self.assertTrue(rows["postgres(superuser)"]["ok"])

    def test_d06_hides_client_addresses(self):
        _, report = run("D-06", None, SCENARIOS["D-06"][0][2])
        self.assertNotIn("10.0.0.5", json.dumps(report["observations"]))
        self.assertEqual(self.rows(report)["postgres 원격 세션"]["current"], "1개")

    def test_d08_rows(self):
        _, report = run("D-08", None, fixed("md5|3"))
        rows = self.rows(report)
        self.assertEqual((rows["password_encryption"]["current"], rows["password_encryption"]["ok"]), ("md5", False))
        self.assertIn("노드별 설정", rows["password_encryption"]["note"])
        self.assertEqual(rows["SCRAM이 아닌 저장 비밀번호"]["current"], "3개")

    def test_d10_rule_summary(self):
        _, report = run("D-10", None, SCENARIOS["D-10"][2][2])
        rows = self.rows(report)
        self.assertEqual(rows["pg_hba 줄 3"]["current"], "host app app 0.0.0.0/0 scram-sha-256")
        self.assertIsNone(rows["pg_hba 줄 3"]["ok"])
        self.assertTrue(rows["pg_hba 줄 1"]["ok"])
        self.assertFalse(rows["pg_hba 줄 1"]["decisive"])

    def test_d11_and_d20_rows_per_database(self):
        _, report = run("D-11", {"D-11": {"dba_roles": ["dba"]}}, SCENARIOS["D-11"][0][2])
        rows = self.rows(report)
        self.assertEqual((rows["app:PUBLIC"]["ok"], rows["app:dba"]["ok"]), (False, True))
        self.assertEqual(rows["DB postgres"]["current"], "DBA 외 SELECT 권한 0건")
        _, report = run("D-20", {"D-20": {"allowed_owners": ["admin"]}}, SCENARIOS["D-20"][0][2])
        self.assertFalse(self.rows(report)["app:app"]["ok"])

    def test_d14_reports_every_file_not_only_the_first_failure(self):
        files = D14Files(**D14_CASES[1][1])
        try:
            _, report = run("D-14", None, files.respond, prepare=files.prepare)
            rows = self.rows(report)
            self.assertEqual(rows[files.paths["pg_hba.conf"]]["current"][:4], "0644")
            self.assertEqual(rows[files.paths["pg_ident.conf"]]["current"][:4], "0666")
            self.assertTrue(rows[files.paths["postgresql.conf"]]["ok"])
            self.assertEqual([row["ok"] for row in report["observations"] if row["decisive"]], [False, False])
            self.assertTrue(report["evidence"].startswith(files.paths["pg_hba.conf"]))
        finally:
            files.close()

    def test_d25_shows_server_version(self):
        _, report = run("D-25", None, SCENARIOS["D-25"][2][2])
        rows = self.rows(report)
        self.assertEqual(rows["server_version"]["current"], "16.4")
        self.assertIsNone(rows["server_version_num"]["ok"])

    def test_d26_rows_and_masking(self):
        _, report = run("D-26", D26_POLICY, SCENARIOS["D-26"][2][2])
        rows = self.rows(report)
        self.assertEqual((rows["log_statement"]["current"], rows["log_statement"]["expected"]), ("none", "ddl"))
        self.assertIsNone(rows["log_disconnections"]["expected"])
        self.assertIn("재시작", rows["logging_collector"]["note"])
        _, report = run("D-26", *SCENARIOS["D-26"][4][1:3])
        self.assertEqual(self.rows(report)["primary_conninfo"]["current"], "(값 숨김)")

    def test_d26_evidence_hides_secret_settings_without_changing_status(self):
        policy = {"D-26": {"required_settings": {"primary_conninfo": "user=a password=hunter2SECRET",
                                                 "ssl_key_file": "/etc/pki/a.key",
                                                 "archive_command": "cp %p /archive/%f",
                                                 "log_statement": "ddl"}}}
        values = dict(logging_collector="on", log_statement="none", ssl_key_file="/etc/pki/b.key",
                      primary_conninfo="host=db password=hunter2SECRET", archive_command="/bin/true")
        rc, report = run("D-26", policy, settings(**values))
        self.assertEqual((rc, report["status"]), (1, "fail"))
        self.assertIn("primary_conninfo=(값 숨김)(기준 (값 숨김))", report["evidence"])
        self.assertIn("ssl_key_file=(값 숨김)(기준 (값 숨김))", report["evidence"])
        self.assertIn("archive_command=(값 숨김)(기준 (값 숨김))", report["evidence"])
        self.assertIn("log_statement=none(기준 ddl)", report["evidence"])
        for secret in ("hunter2SECRET", "/etc/pki", "/bin/true", "/archive"):
            self.assertNotIn(secret, json.dumps(report, ensure_ascii=False))
        # 숨긴 설정이 기준과 같으면 판정은 이전처럼 양호다.
        values.update(log_statement="ddl", ssl_key_file="/etc/pki/a.key",
                      primary_conninfo="user=a password=hunter2SECRET", archive_command="cp %p /archive/%f")
        rc, report = run("D-26", policy, settings(**values))
        self.assertEqual((rc, report["status"]), (0, "pass"))
        self.assertNotIn("hunter2SECRET", json.dumps(report, ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()
