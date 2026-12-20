"""12개 check 결과의 fix_snippet 형식을 확인한다 (DB 접속 없음).

test_check_observations의 가짜 DB 응답 시나리오를 그대로 다시 쓴다.
"""
import json
import re
import unittest

from test_check_observations import (CODES, D04_POLICY, ROOT, SECRETS, D14Files, all_runs, d04, d10, fixed, hba,
                                     load, roles, run)

LANGUAGES = {"sql": "--", "ini": "#", "shell": "#", "json": "//"}
COMMON = re.compile(r"# >>> fix_snippet 공통.*?# <<< fix_snippet 공통\n", re.S)
APPROVE = "현재 상태를 그대로 승인하는 값입니다. 불필요한 항목을 빼고 넣으세요"
# 기준값이 없어 수동 확인이 되는 경우에만 JSON 조각을 만든다.
BASELINE_REQUIRED = {"D-02", "D-03", "D-04", "D-06", "D-10", "D-25"}


def comment(snippet, line):
    return line.lstrip().startswith(LANGUAGES[snippet["language"]])


def actions(snippet):
    """주석이 아닌 실행 줄. JSON의 닫는 괄호만 있는 줄은 뺀다."""
    return [line for line in snippet["lines"] if not comment(snippet, line) and line.strip() not in ("}}", "]", "}")]


class FixSnippetTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runs = list(all_runs())

    def test_common_block_is_identical(self):
        blocks = {code: COMMON.findall((ROOT / "check" / (code + ".sh")).read_text(encoding="utf-8"))
                  for code in CODES}
        for code in CODES:
            with self.subTest(code=code):
                self.assertEqual(len(blocks[code]), 1)
                self.assertEqual(blocks[code], blocks["D-01"])

    def test_format_and_limits(self):
        for code, name, _, _, report in self.runs:
            with self.subTest(code=code, case=name):
                self.assertIn("fix_snippet", report)
                snippet = report["fix_snippet"]
                if snippet is None:
                    continue
                self.assertEqual(set(snippet), {"language", "title", "lines"})
                self.assertIn(snippet["language"], LANGUAGES)
                self.assertIsInstance(snippet["title"], str)
                self.assertTrue(0 < len(snippet["title"]) <= 200)
                self.assertTrue(2 <= len(snippet["lines"]) <= 20, len(snippet["lines"]))
                for line in snippet["lines"]:
                    self.assertIsInstance(line, str)
                    self.assertLessEqual(len(line), 200, line)
                    self.assertNotIn("\n", line)

    def test_snippet_by_verdict(self):
        for code, name, status, _, report in self.runs:
            with self.subTest(code=code, case=name):
                snippet = report["fix_snippet"]
                if status == "pass":
                    self.assertIsNone(snippet)
                elif status == "fail":
                    self.assertIsNotNone(snippet)
                elif name == "no_baseline":
                    self.assertIn(code, BASELINE_REQUIRED)
                    self.assertEqual(snippet["language"], "json")
                elif code in ("D-08", "D-11", "D-20"):
                    self.assertIsNotNone(snippet)
                    self.assertFalse(actions(snippet))
                    self.assertIn(code, " ".join(snippet["lines"]))
                else:
                    self.assertIsNone(snippet)

    def test_header_and_current_value_on_each_action(self):
        for code, name, _, _, report in self.runs:
            snippet = report["fix_snippet"]
            if snippet is None:
                continue
            with self.subTest(code=code, case=name):
                header = snippet["lines"][0]
                self.assertTrue(comment(snippet, header))
                self.assertIn("재시작", header)
                for line in actions(snippet):
                    self.assertIn("현재:", line)
                for line in snippet["lines"]:
                    if "주의!" in line and comment(snippet, line) and "…" not in line:
                        self.assertTrue("현재:" in line or "patroni.yml" in line or "자동 조치하지 않습니다" in line, line)

    def test_no_secret_values(self):
        patterns = load("D-01")["SNIPPET_SECRETS"]
        for code, name, _, _, report in self.runs:
            snippet = report["fix_snippet"]
            if snippet is None:
                continue
            with self.subTest(code=code, case=name):
                text = json.dumps(snippet, ensure_ascii=False)
                for secret in SECRETS + ("hunter2SECRET", "conninfo=", "PGPASSWORD"):
                    self.assertNotIn(secret, text)
                for pattern in patterns:
                    self.assertIsNone(pattern.search("\n".join([snippet["title"]] + snippet["lines"])))

    def test_secret_in_line_drops_whole_snippet(self):
        namespace = load("D-02")
        made = ("sql", "t", "실행: x | 재시작: 불필요",
                ["ALTER ROLE \"a\" NOLOGIN;", "ALTER ROLE \"b\" PASSWORD 'hunter2SECRET';"])
        self.assertIsNone(namespace["finished"](made))
        self.assertIsNotNone(namespace["finished"](made[:3] + (made[3][:1],)))

    def test_password_change_is_guidance_only(self):
        for code, name, _, _, report in self.runs:
            snippet = report["fix_snippet"]
            if snippet is None:
                continue
            with self.subTest(code=code, case=name):
                for line in snippet["lines"]:
                    self.assertNotRegex(line, r"(?i)\bPASSWORD\s+'")
                    self.assertNotRegex(line, r"(?i)ENCRYPTED PASSWORD")

    def test_truncated_snippets_keep_marker_and_footer(self):
        truncated = {(code, name): report["fix_snippet"] for code, name, _, _, report in self.runs
                     if name.startswith("many") and report["fix_snippet"]}
        self.assertEqual({code for code, _ in truncated}, {"D-02", "D-03", "D-10", "D-11", "D-14", "D-26"})
        for (code, name), snippet in truncated.items():
            with self.subTest(code=code, case=name):
                self.assertEqual(len(snippet["lines"]), 20)
                marker = [line for line in snippet["lines"] if "외 " in line and "현재 상태 표" in line]
                self.assertEqual(len(marker), 1)
        self.assertTrue(truncated[("D-26", "many")]["lines"][-1].startswith("SELECT pg_reload_conf();"))

    def test_json_fragments_parse_after_removing_comments(self):
        for code, name, _, _, report in self.runs:
            snippet = report["fix_snippet"]
            if not snippet or snippet["language"] != "json" or name != "no_baseline":
                continue
            with self.subTest(code=code, case=name):
                body = "\n".join(re.sub(r"\s+//.*$", "", line) for line in snippet["lines"][1:])
                data = json.loads("{" + body + "}")
                self.assertEqual(list(data), [code])

    def test_approve_warning_on_current_state_fragments(self):
        for code, name, _, _, report in self.runs:
            if name != "no_baseline":
                continue
            with self.subTest(code=code):
                title = report["fix_snippet"]["title"]
                if code in ("D-02", "D-04", "D-06"):
                    self.assertIn(APPROVE, title)
                else:
                    self.assertNotIn(APPROVE, title)

    def by(self, code, name):
        return next(report for found, case, _, _, report in self.runs if (found, case) == (code, name))

    def test_protected_targets_get_caution_only(self):
        d02 = self.by("D-02", "extra")["fix_snippet"]
        self.assertTrue(any('"intruder" NOLOGIN' in line for line in actions(d02)))
        self.assertFalse(any("replicator" in line for line in actions(d02)))
        self.assertTrue(any("주의!" in line and "replicator" in line for line in d02["lines"]))
        d20 = self.by("D-20", "fail")["fix_snippet"]
        self.assertEqual(actions(d20), [])
        self.assertTrue(all("주의!" in line for line in d20["lines"][1:]))
        d26 = self.by("D-26", "collector_off")["fix_snippet"]
        self.assertEqual(actions(d26), [])
        self.assertIn("Telegraf→Loki", d26["lines"][1])
        different = self.by("D-26", "different")["fix_snippet"]
        self.assertFalse(any("logging_collector" in line for line in actions(different)))
        self.assertIn("ALTER SYSTEM SET log_connections = 'on';", different["lines"][1])

    def test_superuser_and_replication_are_not_revoked(self):
        rc, report = run("D-04", D04_POLICY, d04(("postgres", {"superuser", "createdb"}),
                                                 ("boss", {"superuser", "createdb"}), ("rep2", {"replication"})))
        snippet = report["fix_snippet"]
        joined = "\n".join(actions(snippet))
        self.assertIn('ALTER ROLE "boss" NOCREATEDB;', joined)
        self.assertNotIn("NOSUPERUSER", joined)
        self.assertNotIn("NOREPLICATION", joined)
        self.assertNotIn('"postgres"', joined)
        self.assertEqual(sum("주의!" in line for line in snippet["lines"]), 3)

    def test_d03_valid_until_has_warning(self):
        snippet = self.by("D-03", "fail")["fix_snippet"]
        lines = [line for line in snippet["lines"] if "VALID UNTIL" in line]
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertRegex(line, r"VALID UNTIL '\d{4}-\d{2}-\d{2}';")
            self.assertIn("주의! 만료 전에 비밀번호를 바꾸고 만료일을 다시 정하지 않으면 앱 접속이 끊깁니다", line)
        self.assertFalse(any('"postgres"' in line for line in lines))

    def test_d06_never_shows_client_address(self):
        snippet = self.by("D-06", "remote")["fix_snippet"]
        text = "\n".join(snippet["lines"])
        self.assertNotIn("10.0.0.5", text)
        self.assertIn("원격 세션 1개", text)

    def test_identifiers_are_quoted(self):
        name = 'evil"; DROP TABLE x; --'
        _, report = run("D-02", {"D-02": {"allowed_roles": []}}, fixed(roles(name)))
        self.assertIn('ALTER ROLE "evil""; DROP TABLE x; --" NOLOGIN;', report["fix_snippet"]["lines"][1])

    def test_d10_loopback_trust_is_caution_only(self):
        _, report = run("D-10", {"D-10": {"allowed_cidrs": ["10.0.0.0/16"]}},
                        d10("*", hba(1, "127.0.0.1", "trust", "255.255.255.255"), hba(2, "127.5.0.0/16", "trust"),
                            hba(3, "::1/128", "trust"), hba(4, "0.0.0.0/0", "trust"), hba(5, "10.0.1.0/24", "trust")))
        snippet = report["fix_snippet"]
        self.assertEqual(actions(snippet), [
            "host all all 10.0.0.0/16 scram-sha-256   # 현재: 4행 host all all 0.0.0.0/0 trust",
            "host all all 10.0.1.0/24 scram-sha-256   # 현재: 5행 host all all 10.0.1.0/24 trust"])
        cautions = [line for line in snippet["lines"] if "주의!" in line]
        self.assertEqual(len(cautions), 3)
        for line, number in zip(cautions, ("1행", "2행", "3행")):
            self.assertIn("주의! Patroni·로컬 복제가 이 규칙을 쓸 수 있습니다. 바꾸기 전에 확인하세요.", line)
            self.assertIn("(현재: " + number, line)

    def test_d25_checks_package_name_first(self):
        policy = {"D-25": {"minimum_version_num": {"16": 160011}}}
        for text, check, command in (("16.4", "rpm -qa 'postgresql*'", "dnf upgrade 'postgresql16*'"),
                                     ("16.4 (Debian 16.4-1.pgdg120+2)", "dpkg -l 'postgresql*'",
                                      "apt-get install --only-upgrade postgresql-16")):
            with self.subTest(text=text):
                _, report = run("D-25", policy, fixed({"num": "160004", "text": text}))
                lines = report["fix_snippet"]["lines"]
                index = next(i for i, line in enumerate(lines) if line.startswith(command))
                self.assertEqual(lines[index - 1], "# 먼저 패키지 이름 확인: " + check)

    def test_d14_chown_is_caution_only(self):
        files = D14Files(modes={"postgresql.conf": 0o600, "pg_hba.conf": 0o644, "pg_ident.conf": 0o600})
        try:
            _, report = run("D-14", None, files.respond, prepare=files.prepare)
        finally:
            files.close()
        snippet = report["fix_snippet"]
        joined = "\n".join(snippet["lines"])
        self.assertNotIn("chown", joined)
        self.assertEqual([line.split("   #")[0] for line in actions(snippet)],
                         ["chmod 0640 " + files.paths["pg_hba.conf"]])
        # 임시 파일은 현재 사용자 소유라 소유자 이름이 root·postgres가 아니다. 권한이 기준을 넘는 pg_hba.conf만 실패 행이다.
        cautions = [line for line in snippet["lines"] if "주의!" in line]
        self.assertEqual(len(cautions), 1)
        self.assertIn(files.paths["pg_hba.conf"], cautions[0])
        for line in cautions:
            self.assertIn("소유자가 root·postgres가 아니라 자동 조치 대상이 아닙니다. 소유자를 확인한 뒤 바꾸세요.", line)
            self.assertIn("(현재: 0", line)

    def test_existing_fields_do_not_depend_on_snippet(self):
        """조각 생성이 예외로 실패해도 status·evidence·verdict_reason·observations는 같다."""
        def broken(namespace):
            def fail(status, rows):
                raise RuntimeError("boom")
            namespace["fix"] = fail
        for code, name, status, rc, report in self.runs:
            if code == "D-14" or report["fix_snippet"] is None:
                continue
            with self.subTest(code=code, case=name):
                from test_check_observations import SCENARIOS
                baseline, respond = next((b, r) for case, b, r, _ in SCENARIOS[code] if case == name)
                rc2, again = run(code, baseline, respond, prepare=broken)
                self.assertIsNone(again.pop("fix_snippet"))
                expected = dict(report)
                expected.pop("fix_snippet")
                self.assertEqual((rc2, again), (rc, expected))


if __name__ == "__main__":
    unittest.main()
