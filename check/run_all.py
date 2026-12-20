#!/usr/bin/env python3
"""Run the PostgreSQL controls and render one consistent CCE-DBMS report."""

import argparse
import datetime
import html
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import zipfile
from pathlib import Path
from xml.sax.saxutils import escape


ROOT = Path(__file__).resolve().parent.parent
CHECK_DIR = ROOT / "check"
FIX_DIR = ROOT / "fix"
CATALOG = json.loads((CHECK_DIR / "controls.json").read_text(encoding="utf-8"))
GUIDES = json.loads((FIX_DIR / "remediation_guides.json").read_text(encoding="utf-8"))
CONTROLS = CATALOG["controls"]
EXPECTED_RC = {"pass": 0, "not_applicable": 0, "fail": 1, "unknown": 2}
CODE_PATTERN = re.compile(r"D-[0-9]{2}\Z")


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def json_load(text):
    value = json.loads(text)
    if not isinstance(value, dict):
        raise ValueError("결과가 JSON 객체가 아닙니다.")
    return value


def describe_fix(code):
    path = FIX_DIR / (code + "-fix.sh")
    try:
        result = subprocess.run(["bash", str(path), "--describe"], cwd=str(ROOT),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, timeout=15, check=False)
        if result.returncode == 0:
            return json_load(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    return {"code": code, "mode": CONTROLS[code].get("fix_mode", "manual"),
            "description": "조치 상세 정보를 읽지 못했습니다. fix 스크립트의 --describe를 확인하세요."}


def command_as_postgres(sql, timeout=5):
    psql = shutil.which("psql")
    if not psql:
        return None
    command = [psql, "-XwqAt", "-h", "/var/run/postgresql", "-p", "5432",
               "-U", "postgres", "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-c", sql]
    if hasattr(os, "geteuid") and os.geteuid() == 0 and shutil.which("runuser"):
        command = ["runuser", "-u", "postgres", "--", "env", "-i",
                   "PATH=/usr/bin:/bin", "PGCONNECT_TIMEOUT=2"] + command
    else:
        command = ["env", "-i", "PATH=/usr/bin:/bin", "PGCONNECT_TIMEOUT=2"] + command
    try:
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                universal_newlines=True, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode:
        return None
    return result.stdout.strip()


def collect_node():
    """Collect read-only local node identity; peer discovery is supplied by --merge."""
    identity = {"node_id": socket.gethostname(), "database_role": None,
                "cluster_id": None, "server_version": None, "server_version_num": None}
    raw = command_as_postgres(
        "SELECT json_build_object('database_role', CASE WHEN pg_is_in_recovery() "
        "THEN 'standby' ELSE 'writer' END, 'server_version', current_setting('server_version'), "
        "'server_version_num', current_setting('server_version_num'))::text")
    if raw:
        try:
            values = json.loads(raw)
            if isinstance(values, dict):
                identity.update(values)
        except ValueError:
            pass
    try:
        version_num = int(identity.get("server_version_num") or 0)
    except (TypeError, ValueError):
        version_num = 0
    if version_num >= 90600 and identity.get("database_role") == "standby":
        role = command_as_postgres(
            "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_stat_wal_receiver WHERE status = 'streaming') "
            "THEN 'streaming' ELSE 'standby' END")
        if role in ("streaming", "standby"):
            identity["database_role"] = role
    if version_num >= 90600:
        cluster = command_as_postgres(
            "SELECT system_identifier::text FROM pg_control_system()")
        if cluster and cluster.isdigit():
            identity["cluster_id"] = cluster
    identity["collected"] = identity.get("server_version") is not None
    identity["node_role"] = {"writer": "primary/writer", "streaming": "streaming replica",
                              "standby": "replica"}.get(identity.get("database_role"), "unknown")
    return identity


def normalize_result(code, raw, exit_code, descriptor, checked_at, node):
    control = CONTROLS[code]
    guide = GUIDES.get("controls", {}).get(code, {})
    node = dict(node)
    node["database_role"] = raw.get("database_role") or node.get("database_role")
    node["cluster_id"] = raw.get("database_cluster_id") or node.get("cluster_id")
    node["node_role"] = {"writer": "primary/writer", "streaming": "streaming replica",
                         "standby": "replica"}.get(node.get("database_role"), node.get("node_role", "unknown"))
    status = raw.get("status")
    if status not in EXPECTED_RC:
        status = "unknown"
        raw["status"] = status
        raw["reason_code"] = "invalid_check_result"
        raw["evidence"] = "점검 결과에 유효한 status가 없습니다. 스크립트 출력을 확인하세요."
        raw["verdict_reason"] = raw["evidence"]
    if exit_code != EXPECTED_RC[status]:
        status = "unknown"
        raw["status"] = status
        raw["reason_code"] = "exit_status_mismatch"
        raw["evidence"] = "점검 JSON의 status와 종료 코드가 일치하지 않아 판정을 보류합니다."
        raw["verdict_reason"] = raw["evidence"]

    observations = raw.get("observations")
    if not isinstance(observations, list):
        observations = []
    observations = [row for row in observations if isinstance(row, dict)]
    current_values = {str(row.get("target")): row.get("current") for row in observations
                      if row.get("target") is not None}
    expected_values = {str(row.get("target")): row.get("expected") for row in observations
                       if row.get("target") is not None}
    evidence = str(raw.get("evidence") or "")
    reason = str(raw.get("verdict_reason") or evidence or raw.get("reason_code") or status)
    violations = [row for row in observations if row.get("ok") is False]
    if status == "fail" and not violations:
        violations = [{"detail": evidence or reason}]

    impact = descriptor.get("impact")
    cautions = [impact] if isinstance(impact, str) and impact.strip() else []
    for key in ("cautions", "warnings"):
        value = descriptor.get(key)
        if isinstance(value, list):
            cautions.extend(str(item) for item in value if item)

    source_page = control.get("source_page")
    source = {
        "title": CATALOG["source"]["title"],
        "publisher": CATALOG["source"]["publisher"],
        "url": CATALOG["source"]["url"],
        "page": source_page,
        "page_note": ("점검 스크립트에 적힌 항목 상세 페이지" if source_page else
                      "저장소에 항목 상세 페이지 번호가 기록되어 있지 않음"),
    }
    restart = control.get("restart", "unknown")
    restart_required = False if restart == "no" or restart.startswith("no;") or "reload" in restart.lower() else (
        True if restart.startswith("yes") else None)
    remediation_mode = descriptor.get("mode", control.get("fix_mode", "manual"))
    if status == "not_applicable":
        remediation_mode = "not_applicable"

    item = dict(raw)
    item.update({
        "schema_version": 2,
        "code": code,
        "title": raw.get("title") or control["title"],
        "severity": raw.get("severity"),
        "severity_basis": ("점검 원문이나 기관 기준에 위험 등급이 없어 미지정"),
        "status": status,
        "verdict_reason": reason,
        "evidence": evidence,
        "current_state": observations if observations else evidence,
        "baseline_values": expected_values,
        "actual_values": current_values if current_values else (evidence or None),
        "violation_details": violations,
        "observations": observations,
        "fix_snippet": raw.get("fix_snippet"),
        "remediation": {
            "mode": remediation_mode,
            "script": "fix/{}-fix.sh".format(code),
            "description": descriptor.get("description"),
            "fix_contract": descriptor,
            "resolution_steps": guide.get("resolution_steps", []),
            "verification_steps": guide.get("verification_steps", []),
        },
        "remediation_method": control.get("fix_mode"),
        "restart_required": restart_required,
        "restart_requirement": restart,
        "cautions": cautions,
        "checked_at": checked_at,
        "source": [source],
        "implementation_status": control.get("implementation"),
        "assessment_method": control.get("assessment"),
        "baseline_keys": control.get("baseline_keys", []),
        "node": node,
        "node_comparison": {
            "status": "single_node_observation" if node.get("collected") else "node_identity_unavailable",
            "compared": False,
            "message": "다른 노드 결과와 비교하려면 각 노드에서 같은 명령을 실행한 뒤 --merge로 합치세요.",
        },
        "check_exit_code": exit_code,
    })
    return item


def check_codes(requested=None):
    codes = sorted(CONTROLS)
    if not requested:
        return codes
    invalid = [code for code in requested if code not in CONTROLS or not CODE_PATTERN.fullmatch(code)]
    if invalid:
        raise ValueError("알 수 없는 점검 코드: " + ", ".join(invalid))
    return list(dict.fromkeys(requested))


def run_all(requested=None, baseline_path=None):
    codes = check_codes(requested)
    if baseline_path:
        baseline = json.loads(Path(baseline_path).read_text(encoding="utf-8"))
        if not isinstance(baseline, dict):
            raise ValueError("기준값 파일의 최상위 값은 JSON 객체여야 합니다.")
        os.environ["ALBATROSS_CCE_BASELINE"] = json.dumps(baseline, ensure_ascii=False)

    checked_at = now()
    node = collect_node()
    results = []
    errors = []
    for code in codes:
        descriptor = describe_fix(code)
        script = CHECK_DIR / (code + ".sh")
        exit_code = 2
        try:
            process = subprocess.run(["bash", str(script)], cwd=str(ROOT),
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     universal_newlines=True, timeout=65, check=False)
            exit_code = process.returncode
            raw = json_load(process.stdout)
        except subprocess.TimeoutExpired:
            raw = {"schema_version": 1, "code": code, "status": "unknown",
                   "reason_code": "check_timeout", "evidence": "점검 스크립트가 제한 시간 안에 끝나지 않았습니다."}
            errors.append({"code": code, "error": "timeout"})
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            raw = {"schema_version": 1, "code": code, "status": "unknown",
                   "reason_code": "check_execution_error",
                   "evidence": "점검 스크립트를 실행하거나 JSON 결과를 읽지 못했습니다: {}".format(type(exc).__name__)}
            errors.append({"code": code, "error": "execution_or_json_error"})
        if raw.get("code") != code:
            raw["evidence"] = "점검 결과의 항목 ID가 실행한 스크립트와 다릅니다."
            raw["reason_code"] = "code_mismatch"
            raw["status"] = "unknown"
            raw["verdict_reason"] = raw["evidence"]
            exit_code = 2
        results.append(normalize_result(code, raw, exit_code, descriptor, checked_at, node))
    summary = summarize(results)
    return {
        "schema_version": 2,
        "report_type": "CCE-DBMS",
        "database_product": "PostgreSQL",
        "report_id": "{}-{}".format(node.get("node_id", "node"), checked_at),
        "checked_at": checked_at,
        "node": node,
        "product_scope": CATALOG["product_scope"],
        "summary": summary,
        "items": results,
        "errors": errors,
    }


def summarize(items):
    counts = {status: 0 for status in ("pass", "fail", "unknown", "not_applicable")}
    for item in items:
        status = item.get("status")
        if status not in counts:
            status = "unknown"
        counts[status] += 1
    return {"total": len(items), "counts": counts,
            "result": "fail" if counts["fail"] else "unknown" if counts["unknown"] else "pass"}


def merge_node_reports(reports):
    if len(reports) < 2:
        raise ValueError("노드 비교에는 최소 두 개의 JSON 보고서가 필요합니다.")
    for report in reports:
        if report.get("schema_version") != 2 or not isinstance(report.get("items"), list):
            raise ValueError("--merge 입력은 check/run_all.py의 schema_version 2 보고서여야 합니다.")
    nodes = [report.get("node", {}) for report in reports]
    ids = [node.get("node_id") or "node-{}".format(index + 1) for index, node in enumerate(nodes)]
    if len(set(ids)) != len(ids):
        raise ValueError("노드 ID가 중복됩니다. 각 노드에서 고유한 hostname을 사용해야 합니다.")
    by_report = [{item.get("code"): item for item in report["items"]} for report in reports]
    codes = sorted(set().union(*(set(items) for items in by_report)))
    merged_items = []
    for code in codes:
        per_node = [(ids[index], items[code]) for index, items in enumerate(by_report) if code in items]
        target_values = {}
        for node_id, item in per_node:
            values = item.get("actual_values")
            if not isinstance(values, dict):
                continue
            for target, value in values.items():
                if target == "(생략)":
                    continue
                target_values.setdefault(target, {})[node_id] = value
        differences = []
        for target, values in sorted(target_values.items()):
            if len(values) < len(per_node):
                for node_id, _ in per_node:
                    values.setdefault(node_id, None)
            distinct = {json.dumps(value, ensure_ascii=False, sort_keys=True) for value in values.values()}
            if len(distinct) > 1:
                differences.append({"target": target, "values": values})
        cluster_ids = {node.get("cluster_id") for node in nodes if node.get("cluster_id")}
        cluster_consistent = len(cluster_ids) <= 1 and all(node.get("cluster_id") for node in nodes)
        base = dict(per_node[0][1])
        statuses = [item.get("status", "unknown") for _, item in per_node]
        if "fail" in statuses:
            base["status"] = "fail"
        elif "unknown" in statuses:
            base["status"] = "unknown"
        elif all(status == "not_applicable" for status in statuses):
            base["status"] = "not_applicable"
        else:
            base["status"] = "pass"
        base["verdict_reason"] = "노드별 판정: " + "; ".join(
            "{} {}".format(node_id, item.get("verdict_reason") or status_label(item.get("status")))
            for node_id, item in per_node)
        base["violation_details"] = [
            {"node_id": node_id, "detail": detail}
            for node_id, item in per_node
            for detail in item.get("violation_details", [])
        ]
        base["check_exit_code"] = EXPECTED_RC.get(base["status"], 2)
        base["node_comparison"] = {
            "status": "compared",
            "compared": True,
            "nodes": [{"node_id": node_id,
                       "database_role": item.get("node", {}).get("database_role"),
                       "cluster_id": item.get("node", {}).get("cluster_id"),
                       "server_version": item.get("node", {}).get("server_version"),
                       "status": item.get("status"),
                       "actual_values": item.get("actual_values")} for node_id, item in per_node],
            "cluster_consistent": cluster_consistent,
            "cluster_ids": sorted(cluster_ids),
            "differences": differences,
        }
        merged_items.append(base)
    checked_at = now()
    all_results = [item.get("status", "unknown") for item in merged_items]
    summary = summarize(merged_items)
    if any(not item.get("cluster_consistent", True) for item in
           [row["node_comparison"] for row in merged_items]):
        summary["cluster_warning"] = "입력 보고서의 클러스터 ID가 일치하지 않거나 일부 클러스터 ID를 확인할 수 없습니다."
    if "fail" in all_results:
        summary["result"] = "fail"
    elif "unknown" in all_results:
        summary["result"] = "unknown"
    elif summary.get("cluster_warning"):
        summary["result"] = "unknown"
    summary["drift_controls"] = [item["code"] for item in merged_items
                                  if item.get("node_comparison", {}).get("differences")]
    if summary.get("result") == "pass" and (summary["drift_controls"] or summary.get("cluster_warning")):
        summary["result"] = "unknown"
    return {
        "schema_version": 2,
        "report_type": "CCE-DBMS-node-comparison",
        "database_product": "PostgreSQL",
        "checked_at": checked_at,
        "nodes": nodes,
        "product_scope": CATALOG["product_scope"],
        "summary": summary,
        "items": merged_items,
        "errors": [error for report in reports for error in report.get("errors", [])],
    }


def status_label(status):
    return {"pass": "양호", "fail": "취약", "unknown": "수동 확인", "not_applicable": "적용 제외"}.get(status, "확인 필요")


REPORT_STYLE = """
body{font:14px/1.6 system-ui,"Malgun Gothic",sans-serif;margin:3vw;color:#222436;background:#f6f8fc}
.meta,small{color:#62667a}.summary{display:flex;flex-wrap:wrap;gap:12px;list-style:none;padding:0}
.summary li,button{background:white;border:1px solid #dedfea;border-radius:8px;padding:7px 12px}
button,summary{color:#224fc1;cursor:pointer;font:inherit;font-weight:600}
button:hover{background:#eff4ff}.scroll{overflow:auto}table{border-collapse:collapse;background:white;width:100%}
th,td{padding:12px;text-align:left;border-bottom:1px solid #e7e7ef;overflow-wrap:anywhere}
th{background:#edf1fa}body>.scroll>table{min-width:760px}body>.scroll>table>tbody>tr>td:last-child{min-width:100px}
.fail{--tone:#ba2339}.pass{--tone:#067554}.unknown,.not_applicable{--tone:#62667a}
.reason,td:nth-child(2),.badge{color:var(--tone,inherit)}.badge{font-weight:700}
dialog{width:min(920px,94vw);max-height:90vh;padding:0;border:0;border-radius:16px;color:inherit}
dialog::backdrop{background:#15152677}header{background:white;position:sticky;top:0;border-bottom:1px solid #dedfea;padding:18px 26px}
article{padding:8px 26px 26px;overflow-wrap:anywhere}header button,.copy{float:right}
h2{margin:8px 0;font-size:20px}h3{font-size:15px;margin:18px 0 6px}
.reason,pre{border-radius:6px;padding:12px;background:#f6f6fa}
.reason{border-left:3px solid var(--tone)}.reason p{margin:4px 0;color:#252637}
pre{white-space:pre-wrap;overflow-wrap:anywhere}details{margin:10px 0}details table{min-width:500px}
@media(max-width:600px){article,header{padding:14px}h2{font-size:17px}}
"""

# Keep native details usable when scripting or modal dialogs are unavailable.
REPORT_SCRIPT = """
const modal = document.querySelector('dialog');
if (modal && typeof modal.showModal === 'function') {
  const article = modal.querySelector('article');
  for (const summary of document.querySelectorAll('td > details > summary')) {
    summary.addEventListener('click', event => {
      event.preventDefault();
      const cells = summary.closest('tr').cells;
      const badge = modal.querySelector('.badge');
      badge.className = 'badge ' + cells[1].className;
      badge.textContent = cells[1].textContent + '　' + cells[0].textContent + '　중요도 ' + cells[3].textContent;
      modal.querySelector('h2').textContent = cells[2].textContent;
      article.textContent = '';
      for (const part of Array.from(summary.parentElement.children).slice(1)) {
        article.appendChild(part.cloneNode(true));
      }
      for (const pre of article.querySelectorAll('pre.snippet')) {
        const button = document.createElement('button');
        button.textContent = '복사';
        button.className = 'copy';
        button.onclick = async () => {
          try {
            await navigator.clipboard.writeText(pre.textContent);
            button.textContent = '복사 완료';
          } catch {
            const range = document.createRange();
            range.selectNodeContents(pre);
            const selection = window.getSelection();
            selection.removeAllRanges();
            selection.addRange(range);
            button.textContent = '선택됨 · 직접 복사';
          }
        };
        pre.before(button);
      }
      modal.showModal();
      modal.scrollTop = 0;
    });
  }
  modal.querySelector('button').onclick = () => modal.close();
}
"""


def render_html(report):
    counts = report.get("summary", {}).get("counts", {})
    cards = "".join("<li>{}: {}</li>".format(status_label(key), counts.get(key, 0))
                    for key in ("pass", "fail", "unknown", "not_applicable"))
    rows = []
    for item in report.get("items", []):
        fix = item.get("remediation", {})
        status = item.get("status", "unknown")
        safe = lambda value: html.escape(str(value if value is not None else ""))
        state = item.get("current_state")
        observations = item.get("observations") or []
        if observations:
            observation_rows = "".join(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    safe(row.get("target")), safe(row.get("current")), safe(row.get("expected") if row.get("expected") is not None else "기준 미지정"),
                    safe("양호" if row.get("ok") is True else "미충족" if row.get("ok") is False else "확인 필요"),
                    safe(row.get("note"))) for row in observations)
            state_html = "<table><thead><tr><th>대상</th><th>현재 상태</th><th>기준값</th><th>결과</th><th>참고</th></tr></thead><tbody>{}</tbody></table>".format(observation_rows)
        else:
            state_html = "<pre>{}</pre>".format(safe(state))

        snippet = item.get("fix_snippet")
        if isinstance(snippet, dict) and snippet.get("lines"):
            snippet_text = "\n".join(str(line) for line in snippet.get("lines", []))
            snippet_html = "<h3>수정할 부분</h3><p>{} · {}</p><pre class='snippet'>{}</pre>".format(
                safe(snippet.get("title")), safe(snippet.get("language")), safe(snippet_text))
        else:
            snippet_html = ""

        comparison = item.get("node_comparison") or {}
        compared_nodes = comparison.get("nodes") or []
        if compared_nodes:
            node_rows = "".join("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                safe(node.get("node_id")), safe(node.get("database_role")), safe(node.get("server_version")),
                safe(status_label(node.get("status"))), safe(json.dumps(node.get("actual_values"), ensure_ascii=False)))
                for node in compared_nodes)
            node_html = "<table><thead><tr><th>노드</th><th>역할</th><th>버전</th><th>판정</th><th>관찰값</th></tr></thead><tbody>{}</tbody></table>".format(node_rows)
            if comparison.get("differences"):
                node_html += "<h4>노드 간 차이</h4><pre>{}</pre>".format(safe(json.dumps(comparison["differences"], ensure_ascii=False, indent=2)))
        else:
            node = item.get("node") or report.get("node") or {}
            node_html = "<p>{} · {} · {} · cluster {}</p><p>{}</p>".format(
                safe(node.get("node_id")), safe(node.get("database_role")), safe(node.get("server_version")),
                safe(node.get("cluster_id") or "확인 불가"),
                safe(comparison.get("message") or "노드별 결과를 --merge로 병합하면 차이를 확인할 수 있습니다."))

        evidence_heading = {"pass": "양호 근거", "fail": "취약 근거", "unknown": "수동 확인 내용",
                            "not_applicable": "적용 제외 근거"}.get(status, "판정 근거")
        sources = "".join("<li><a href=\"{}\">{}{}</a></li>".format(
            safe(source.get("url") if re.match(r"^https?://", str(source.get("url"))) else "#"), safe(source.get("title")),
            safe(" · p." + str(source["page"]) if source.get("page") else ""))
            for source in item.get("source", []))
        detail = ["<section class=\"reason {}\"><strong>{}</strong><p>{}</p></section>".format(
                      safe(status), safe(evidence_heading), safe(item.get("verdict_reason"))),
                  "<h3>현재 상태</h3><details><summary>자세히 보기</summary><div class='scroll'>{}</div></details>".format(state_html),
                  "<h3>위반 상세</h3><pre>{}</pre>".format(safe(json.dumps(item.get("violation_details"), ensure_ascii=False, indent=2))),
                  snippet_html,
                  "<details><summary>다른 DB 노드 비교</summary><div class='scroll'>{}</div></details>".format(node_html),
                  "<h3>조치 방법</h3><p>{} · <code>{}</code></p><p>{}</p>".format(
                      safe(fix.get("mode") or "manual"), safe(fix.get("script")), safe(fix.get("description"))),
                  "<h4>조치 안내</h4><ol>{}</ol>".format("".join("<li>{}</li>".format(safe(step)) for step in fix.get("resolution_steps", []))),
                  "<h4>조치 후 확인</h4><ol>{}</ol>".format("".join("<li>{}</li>".format(safe(step)) for step in fix.get("verification_steps", []))),
                  "<p>중요도: {} · 재시작 필요: {} · 점검 시각: {}</p>".format(
                      safe(item.get("severity") or "기관 기준 미지정"),
                      safe("예" if item.get("restart_required") is True else "아니오" if item.get("restart_required") is False else item.get("restart_requirement") or "확인 필요"),
                      safe(item.get("checked_at"))),
                  "<h3>주의사항</h3><ul>{}</ul>".format("".join("<li>{}</li>".format(safe(note)) for note in item.get("cautions", []))),
                  "<details><summary>점검 기준과 출처</summary><ul>{}</ul></details>".format(sources)]
        rows.append("<tr><td>{}</td><td class=\"{}\">{}</td><td>{}</td><td>{}</td><td>{}</td><td><details><summary>상세 보기</summary>{}</details></td></tr>".format(
            safe(item.get("code")), safe(status), safe(status_label(status)), safe(item.get("title")),
            safe(item.get("severity") or "미지정"), safe(item.get("verdict_reason")), "".join(detail)))
    node = report.get("node") or {}
    metadata = " · ".join(html.escape(str(value)) for value in
                          (node.get("node_id"), node.get("database_role"), node.get("server_version")) if value)
    return """<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CCE-DBMS 점검 보고서</title><style>
{style}
</style></head><body><h1>CCE-DBMS 점검 보고서</h1>
<p class="meta">점검 시각: {checked_at} · {node} · 판정: {result}</p>
<ul class="summary">{cards}</ul><div class="scroll"><table><thead><tr><th>ID</th><th>상태</th><th>항목</th><th>중요도</th><th>판정 근거</th><th>상세</th></tr></thead>
<tbody>{rows}</tbody></table></div>
<dialog aria-labelledby="detail-title"><header><button type="button">닫기</button>
<span class="badge"></span><h2 id="detail-title"></h2><small>{node}　{checked_at}</small></header>
<article></article></dialog><script>{script}</script></body></html>""".format(
        checked_at=html.escape(str(report.get("checked_at", ""))), node=metadata,
        result=status_label(report.get("summary", {}).get("result", "unknown")),
        style=REPORT_STYLE, script=REPORT_SCRIPT, cards=cards, rows="".join(rows))


def xml_safe(value):
    text = str(value)
    text = "".join(char for char in text if char in "\t\n\r" or ord(char) >= 32)
    return escape(text)


def xlsx_cell(reference, value):
    text = xml_safe(value)
    return '<c r="{}" t="inlineStr"><is><t xml:space="preserve">{}</t></is></c>'.format(reference, text)


def column_name(number):
    result = ""
    while number:
        number, remainder = divmod(number - 1, 26)
        result = chr(65 + remainder) + result
    return result


def worksheet_xml(rows):
    parts = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
             '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>']
    for row_number, row in enumerate(rows, 1):
        parts.append('<row r="{}">'.format(row_number))
        for column_number, value in enumerate(row, 1):
            if value is None:
                value = ""
            parts.append(xlsx_cell(column_name(column_number) + str(row_number), value))
        parts.append("</row>")
    parts.append("</sheetData></worksheet>")
    return "".join(parts)


def render_xlsx(report):
    summary_rows = [["항목 ID", "항목", "중요도", "판정", "판정 근거", "현재 상태", "기준값", "실제값",
                     "위반 상세", "조치 스크립트", "조치 방식", "재시작 필요", "주의사항", "노드 비교", "점검 시각", "출처"]]
    observation_rows = [["항목 ID", "대상", "현재값", "기준값", "충족", "판정 결정", "참고"]]
    guide_rows = [["항목 ID", "조치 방식", "영향/주의", "조치 안내", "조치 후 확인", "조치 조각"]]
    for item in report.get("items", []):
        remediation = item.get("remediation", {})
        summary_rows.append([
            item.get("code"), item.get("title"), item.get("severity") or "미지정",
            status_label(item.get("status")), item.get("verdict_reason"),
            json.dumps(item.get("current_state"), ensure_ascii=False),
            json.dumps(item.get("baseline_values"), ensure_ascii=False),
            json.dumps(item.get("actual_values"), ensure_ascii=False),
            json.dumps(item.get("violation_details"), ensure_ascii=False),
            remediation.get("script"), remediation.get("mode"),
            "예" if item.get("restart_required") is True else "아니오" if item.get("restart_required") is False else item.get("restart_requirement"),
            json.dumps(item.get("cautions", []), ensure_ascii=False),
            json.dumps(item.get("node_comparison"), ensure_ascii=False), item.get("checked_at"),
            json.dumps(item.get("source", []), ensure_ascii=False),
        ])
        observations = item.get("observations") or []
        if observations:
            for row in observations:
                observation_rows.append([item.get("code"), row.get("target"), row.get("current"), row.get("expected"),
                                         row.get("ok"), row.get("decisive"), row.get("note")])
        else:
            observation_rows.append([item.get("code"), "요약", item.get("evidence"), "", "", "", "구조화된 상세 관찰값이 제공되지 않았습니다."])
        guide_rows.append([item.get("code"), remediation.get("mode"),
                           "\n".join(item.get("cautions", [])),
                           "\n".join(remediation.get("resolution_steps", [])),
                           "\n".join(remediation.get("verification_steps", [])),
                           json.dumps(item.get("fix_snippet"), ensure_ascii=False)])

    workbook = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>
<sheet name="요약" sheetId="1" r:id="rId1"/><sheet name="현재상태" sheetId="2" r:id="rId2"/><sheet name="조치가이드" sheetId="3" r:id="rId3"/>
</sheets></workbook>'''
    rels = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>
<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>
</Relationships>'''
    root_rels = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>'''
    content_types = '''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>'''
    import io
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", root_rels)
        archive.writestr("xl/workbook.xml", workbook)
        archive.writestr("xl/_rels/workbook.xml.rels", rels)
        archive.writestr("xl/worksheets/sheet1.xml", worksheet_xml(summary_rows))
        archive.writestr("xl/worksheets/sheet2.xml", worksheet_xml(observation_rows))
        archive.writestr("xl/worksheets/sheet3.xml", worksheet_xml(guide_rows))
    return output.getvalue()


def write_output(report, output_format, destination=None):
    if output_format == "json":
        content = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        binary = False
    elif output_format == "html":
        content = render_html(report)
        binary = False
    else:
        content = render_xlsx(report)
        binary = True
    if destination:
        path = Path(destination)
        if binary:
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    elif binary:
        sys.stdout.buffer.write(content)
    else:
        sys.stdout.write(content)


def main(argv=None):
    parser = argparse.ArgumentParser(description="전체 CCE-DBMS 점검을 실행하고 JSON/HTML/XLSX 보고서를 만듭니다.")
    parser.add_argument("--format", choices=("json", "html", "xlsx"), default="json")
    parser.add_argument("--output", help="결과 파일 경로. 생략하면 표준 출력으로 보냅니다.")
    parser.add_argument("--code", action="append", help="선택 점검 코드. 반복 지정 가능하며 기본값은 D-01~D-26 전체입니다.")
    parser.add_argument("--baseline", help="ALBATROSS_CCE_BASELINE JSON 파일")
    parser.add_argument("--merge", nargs="+", metavar="REPORT", help="각 노드의 JSON 보고서를 병합해 설정 차이를 비교합니다.")
    parser.add_argument("--input", help="기존 schema_version 2 JSON 결과를 HTML/XLSX로 변환합니다.")
    args = parser.parse_args(argv)
    try:
        if args.input:
            if args.merge or args.baseline or args.code:
                raise ValueError("--input은 --merge/--baseline/--code와 함께 쓸 수 없습니다.")
            report = json.loads(Path(args.input).read_text(encoding="utf-8"))
            if not isinstance(report, dict) or report.get("schema_version") != 2:
                raise ValueError("--input은 schema_version 2 JSON 보고서여야 합니다.")
        elif args.merge:
            if args.baseline or args.code:
                raise ValueError("--merge와 --baseline/--code를 함께 쓸 수 없습니다.")
            reports = [json.loads(Path(path).read_text(encoding="utf-8")) for path in args.merge]
            report = merge_node_reports(reports)
        else:
            report = run_all(args.code, args.baseline)
        write_output(report, args.format, args.output)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    result = report.get("summary", {}).get("result")
    return {"pass": 0, "fail": 1, "unknown": 2}.get(result, 2)


if __name__ == "__main__":
    sys.exit(main())
