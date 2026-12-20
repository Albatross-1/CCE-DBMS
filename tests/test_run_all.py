import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
import xml.etree.ElementTree as ET

from check import run_all


ROOT = Path(__file__).resolve().parents[1]
REPORT_FIELDS = {
    "schema_version", "code", "title", "severity", "status", "verdict_reason",
    "current_state", "baseline_values", "actual_values", "violation_details",
    "remediation", "remediation_method", "restart_required", "restart_requirement",
    "cautions", "checked_at", "source", "node_comparison",
}


class ControlCatalogTest(unittest.TestCase):
    def test_catalog_covers_readme_checks_and_fix_scripts(self):
        expected = {"D-{:02d}".format(number) for number in range(1, 27)}
        self.assertEqual(set(run_all.CONTROLS), expected)
        self.assertEqual({path.stem for path in (ROOT / "check").glob("D-*.sh")}, expected)
        self.assertEqual({path.name[:-len("-fix.sh")] for path in (ROOT / "fix").glob("D-*-fix.sh")}, expected)

    def test_catalog_titles_match_readme(self):
        titles = {}
        inventory = (ROOT / "README.md").read_text(encoding="utf-8").split("## 점검 스크립트", 1)[0]
        for line in inventory.splitlines():
            if line.startswith("| D-"):
                columns = [part.strip() for part in line.strip().strip("|").split("|")]
                titles[columns[0]] = columns[1]
        self.assertEqual(set(titles), set(run_all.CONTROLS))
        for code, title in titles.items():
            self.assertEqual(run_all.CONTROLS[code]["title"], title, code)


class StandardReportTest(unittest.TestCase):
    def test_node_identity_classifies_streaming_replica(self):
        with mock.patch.object(run_all, "command_as_postgres", side_effect=[
                json.dumps({"database_role": "standby", "server_version": "16.4",
                            "server_version_num": "160004"}),
                "streaming", "7412345678901234567"]):
            node = run_all.collect_node()
        self.assertEqual(node["database_role"], "streaming")
        self.assertEqual(node["node_role"], "streaming replica")
        self.assertEqual(node["cluster_id"], "7412345678901234567")

    def test_full_run_emits_a_standard_result_for_every_control(self):
        node = {"node_id": "pg-test", "database_role": "writer", "cluster_id": "1234",
                "server_version": "16.4", "server_version_num": "160004", "collected": True}

        def fake_run(command, **kwargs):
            code = Path(command[-1]).stem
            result = {"schema_version": 1, "code": code, "status": "unknown",
                      "reason_code": "manual_review_required", "evidence": "테스트 증거"}
            return SimpleNamespace(returncode=2, stdout=json.dumps(result), stderr="")

        with mock.patch.object(run_all, "collect_node", return_value=node), \
                mock.patch.object(run_all, "describe_fix", return_value={"mode": "manual", "impact": "변경 전 검토"}), \
                mock.patch.object(run_all.subprocess, "run", side_effect=fake_run):
            report = run_all.run_all()

        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(len(report["items"]), 26)
        self.assertEqual(report["summary"]["counts"]["unknown"], 26)
        for item in report["items"]:
            with self.subTest(code=item["code"]):
                self.assertTrue(REPORT_FIELDS.issubset(item))
                self.assertEqual(item["schema_version"], 2)
                self.assertEqual(item["status"], "unknown")
                self.assertEqual(item["remediation"]["script"], "fix/{}-fix.sh".format(item["code"]))
                self.assertEqual(item["node"]["database_role"], "writer")

    def test_failures_and_unknowns_have_distinct_evidence(self):
        descriptor = {"mode": "manual", "impact": "검토"}
        node = {"node_id": "n1", "collected": False}
        row = {"target": "setting_x", "current": "off", "expected": "on", "ok": False,
               "note": "기준값 불일치", "decisive": True}
        item = run_all.normalize_result("D-26", {
            "schema_version": 1, "code": "D-26", "status": "fail", "evidence": "setting_x가 off입니다.",
            "observations": [row], "fix_snippet": None,
        }, 1, descriptor, "2026-01-01T00:00:00+09:00", node)
        self.assertEqual(item["violation_details"], [row])
        self.assertEqual(item["baseline_values"], {"setting_x": "on"})
        self.assertEqual(item["actual_values"], {"setting_x": "off"})
        self.assertFalse(item["restart_required"])

    def test_node_merge_identifies_setting_differences(self):
        reports = []
        for node_id, current, role in (("writer-a", "on", "writer"), ("replica-b", "off", "standby")):
            item = run_all.normalize_result("D-26", {
                "schema_version": 1, "code": "D-26", "status": "fail" if current == "off" else "pass",
                "evidence": "log_connections={}".format(current),
                "observations": [{"target": "log_connections", "current": current, "expected": "on",
                                  "ok": current == "on", "decisive": True, "note": ""}],
            }, 1 if current == "off" else 0, {"mode": "auto"}, "2026-01-01T00:00:00+09:00",
                {"node_id": node_id, "database_role": role, "cluster_id": "same-cluster",
                 "server_version": "16.4", "collected": True})
            reports.append({"schema_version": 2, "node": item["node"], "items": [item],
                            "summary": {"counts": {}, "result": "fail" if current == "off" else "pass"},
                            "errors": []})

        merged = run_all.merge_node_reports(reports)
        comparison = merged["items"][0]["node_comparison"]
        self.assertEqual(comparison["status"], "compared")
        self.assertTrue(comparison["cluster_consistent"])
        self.assertEqual(comparison["differences"], [{"target": "log_connections",
                                                       "values": {"writer-a": "on", "replica-b": "off"}}])
        self.assertEqual(merged["summary"]["result"], "fail")

    def test_node_drift_requires_review_even_when_each_node_passes(self):
        reports = []
        for node_id, current in (("a", "600"), ("b", "700")):
            item = run_all.normalize_result("D-26", {
                "schema_version": 1, "code": "D-26", "status": "pass", "evidence": "policy met",
                "observations": [{"target": "log_rotation_age", "current": current, "expected": None,
                                  "ok": True, "decisive": True, "note": ""}],
            }, 0, {"mode": "auto"}, "2026-01-01T00:00:00+09:00",
                {"node_id": node_id, "database_role": "writer", "cluster_id": "same",
                 "server_version": "16.4", "collected": True})
            reports.append({"schema_version": 2, "node": item["node"], "items": [item], "errors": []})
        merged = run_all.merge_node_reports(reports)
        self.assertEqual(merged["summary"]["result"], "unknown")
        self.assertEqual(merged["summary"]["drift_controls"], ["D-26"])

    def test_detail_dialog_keeps_fallback_and_escapes_snippet(self):
        item = {"code": "D-08", "status": "unknown", "title": "test",
                "fix_snippet": {"language": "shell", "title": "review",
                                "lines": ["# </pre><script>bad()</script>"]}}
        page = run_all.render_html({"items": [item]})
        self.assertIn("<details><summary>상세 보기</summary>", page)
        self.assertIn("<dialog ", page)
        self.assertIn("navigator.clipboard.writeText(pre.textContent)", page)
        self.assertIn("&lt;script&gt;bad()", page)
        self.assertNotIn("<script>bad()", page)
        item.update(status="pass", fix_snippet=None)
        self.assertNotIn("<h3>수정할 부분</h3>", run_all.render_html({"items": [item]}))

    def test_html_escapes_report_values(self):
        report = {"checked_at": "time", "summary": {"result": "pass", "counts": {}},
                  "node": {}, "items": [{"code": "D-01", "status": "pass",
                      "title": "<script>alert(1)</script>", "verdict_reason": "safe",
                      "current_state": "<img src=x>", "baseline_values": {}, "violation_details": [],
                      "remediation": {"mode": "manual", "script": "fix/D-01-fix.sh",
                                      "resolution_steps": [], "verification_steps": []},
                      "fix_snippet": None, "node_comparison": {}, "cautions": [], "source": []}]}
        document = run_all.render_html(report)
        self.assertNotIn("<script>alert(1)</script>", document)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", document)

    def test_html_details_render_observations_and_state_fields(self):
        item = run_all.normalize_result("D-01", {
            "schema_version": 1, "code": "D-01", "status": "fail",
            "evidence": "postgres 설정 확인 필요", "verdict_reason": "postgres 계정이 취약입니다.",
            "observations": [{"target": "postgres", "current": "trust", "expected": "scram-sha-256",
                              "ok": False, "note": "인증 규칙", "decisive": True}],
        }, 1, {"mode": "manual", "impact": "변경 전 영향 검토"},
            "2026-12-18T12:00:00+09:00", {"node_id": "pg-a", "database_role": "writer",
                                              "server_version": "16.4", "cluster_id": "cluster-a",
                                              "collected": True})
        document = run_all.render_html({"checked_at": item["checked_at"],
                                        "summary": {"result": "fail", "counts": {}},
                                        "node": item["node"], "items": [item]})
        for expected in ("취약 근거", "현재 상태", "기준값", "trust", "writer", "재시작 필요", "점검 기준과 출처"):
            self.assertIn(expected, document)

    def test_xlsx_is_a_valid_ooxml_archive_with_three_report_sheets(self):
        report = {"items": [{"code": "D-01", "title": "계정", "status": "pass",
                             "verdict_reason": "양호", "current_state": "OK", "baseline_values": {},
                             "actual_values": "OK", "violation_details": [], "remediation": {
                                 "script": "fix/D-01-fix.sh", "mode": "manual",
                                 "resolution_steps": ["step"], "verification_steps": ["verify"]},
                             "observations": [], "fix_snippet": None, "restart_required": False,
                             "restart_requirement": "no", "cautions": [], "node_comparison": {},
                             "checked_at": "time", "source": []}]}
        content = run_all.render_xlsx(report)
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            self.assertEqual(archive.testzip(), None)
            workbook = ET.fromstring(archive.read("xl/workbook.xml"))
            namespace = {"x": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
            names = [sheet.attrib["name"] for sheet in workbook.findall("x:sheets/x:sheet", namespace)]
            self.assertEqual(names, ["요약", "현재상태", "조치가이드"])
            sheet = ET.fromstring(archive.read("xl/worksheets/sheet1.xml"))
            text = "".join(node.text or "" for node in sheet.findall(".//x:t", namespace))
            self.assertIn("D-01", text)

    def test_existing_json_can_render_html_without_rechecking(self):
        report = {"schema_version": 2, "summary": {"result": "pass", "counts": {}},
                  "checked_at": "time", "node": {}, "items": []}
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "report.json"
            destination = Path(directory) / "report.html"
            source.write_text(json.dumps(report), encoding="utf-8")
            result = run_all.main(["--input", str(source), "--format", "html", "--output", str(destination)])
            self.assertEqual(result, 0)
            self.assertIn("CCE-DBMS 점검 보고서", destination.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
