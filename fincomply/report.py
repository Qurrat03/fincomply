"""Evidence layer: saves a dated JSON + HTML report for every run and compares with the previous run."""
import json, os, subprocess, uuid, html
from datetime import datetime, timezone
from pathlib import Path

def _git(args, cwd):
    try:
        r = subprocess.run(["git"] + args, capture_output=True, text=True, cwd=cwd, timeout=20)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""

def latest_report(reports_dir):
    files = sorted(Path(reports_dir).glob("report_*.json"), key=lambda p: p.stat().st_mtime)
    return json.loads(files[-1].read_text(encoding="utf-8")) if files else None

def build_report(target, results, summary, scanner_status, exposure, reports_dir, coverage_summary=None):
    now = datetime.now(timezone.utc)
    prev = latest_report(reports_dir)
    commit = os.environ.get("GITHUB_SHA") or _git(["rev-parse", "HEAD"], ".") or "not-a-git-repo"
    repo = os.environ.get("GITHUB_REPOSITORY") or Path(".").resolve().name
    rep = {"report_id": "FC-" + now.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4], "repository": repo, "commit": commit[:12],
           "scan_time_utc": now.strftime("%Y-%m-%d %H:%M:%S"), "target": str(target), "scanner_status": scanner_status,
           "summary": summary, "controls": results, "financial_exposure": exposure,
           "coverage_summary": coverage_summary or {}, "remediation_status": {r["id"]: ("open" if r["status"] == "FAIL" else "n/a") for r in results},
           "disclaimer": "Compliance-assistance prototype for selected controls. Not a certification of compliance. Exposure is an illustrative scenario."}
    if prev:
        pf = {c["id"] for c in prev["controls"] if c["status"] == "FAIL"}
        cf = {c["id"] for c in results if c["status"] == "FAIL"}
        rep["comparison_with_previous"] = {"previous_report": prev["report_id"], "previous_failed": len(pf), "current_failed": len(cf),
                                           "resolved": sorted(pf - cf), "new_failures": sorted(cf - pf)}
    return rep

def save_report(rep, reports_dir):
    d = Path(reports_dir); d.mkdir(parents=True, exist_ok=True)
    stamp = rep["report_id"].replace("FC-", "")
    jp = d / ("report_%s.json" % stamp); hp = d / ("report_%s.html" % stamp)
    jp.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    (d / ("report_%s.sarif" % stamp)).write_text(json.dumps(to_sarif(rep), indent=2), encoding="utf-8")
    hp.write_text(to_html(rep), encoding="utf-8")
    return jp, hp

def to_sarif(rep):
    """SARIF 2.1.0 export so compatible platforms (for example GitHub code scanning) can show findings on code lines."""
    lvl = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note"}
    rules, results = [], []
    for c in rep["controls"]:
        rules.append({"id": c["id"], "name": c["title"], "shortDescription": {"text": c["title"]}, "help": {"text": c["remediation"]},
                      "properties": {"pci_dss": c["pci_dss"], "sbp_trm": c["sbp_trm"]}})
        for f in c["findings"]:
            if not f.get("fails"): continue
            res = {"ruleId": c["id"], "level": lvl.get(c["severity"], "warning"), "message": {"text": f["finding"]}}
            if f.get("file"):
                loc = {"artifactLocation": {"uri": "%s/%s" % (rep["target"].rstrip("/"), f["file"])}}
                if f.get("line"): loc["region"] = {"startLine": int(f["line"])}
                res["locations"] = [{"physicalLocation": loc}]
            results.append(res)
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "FinComply", "version": "0.3.0", "rules": rules}}, "results": results}]}

def to_html(rep):
    e = html.escape; s = rep["summary"]
    color = {"PASS": "#2e7d32", "WARN": "#ef6c00", "BLOCK": "#c62828"}[s["decision"]]
    rows = ""
    for c in rep["controls"]:
        fl = "".join("<li>%s <small>(%s%s%s)</small></li>" % (e(f["finding"]), e(str(f.get("file") or "-")), (":%s" % f["line"]) if f.get("line") else "", (", function %s" % e(f["function"])) if f.get("function") else "") for f in c["findings"] if f.get("fails")) or "-"
        rows += "<tr><td>%s</td><td>%s</td><td>%s</td><td><b>%s</b></td><td>%s</td><td>%s</td><td><ul>%s</ul></td></tr>" % (e(c["id"]), e(c["title"]), e(c["severity"]), e(c["status"]), e(c["pci_dss"]), e(c["sbp_trm"]), fl)
    x = rep["financial_exposure"]
    return """<!doctype html><html><head><meta charset="utf-8"><title>FinComply evidence %s</title>
<style>body{font-family:Georgia,serif;margin:30px;max-width:1100px}table{border-collapse:collapse;width:100%%}td,th{border:1px solid #999;padding:6px;font-size:13px;vertical-align:top}th{background:#eee}
.d{display:inline-block;padding:6px 14px;color:#fff;background:%s;border-radius:4px;font-weight:bold}small{color:#555}</style></head><body>
<h1>FinComply Audit Evidence Report</h1><p><b>Report ID:</b> %s<br><b>Repository:</b> %s &nbsp; <b>Commit:</b> %s<br><b>Scan time (UTC):</b> %s<br><b>Target:</b> %s</p>
<p><span class="d">%s</span> &nbsp; %s &nbsp; | Compliance score (evaluated controls): <b>%s%%</b> | Passed %s, Failed %s, Not evaluated %s</p>
<table><tr><th>ID</th><th>Control</th><th>Severity</th><th>Status</th><th>Potential PCI DSS relevance</th><th>SBP TRM area</th><th>Failing findings</th></tr>%s</table>
<h3>Illustrative financial exposure (scenario only)</h3><p>%s transactions/day x %s hours downtime = %s affected transactions; assumed loss Rs %s each = <b>Rs %s</b> illustrative exposure. Actual financial loss: not measured.</p>
<p><small>%s</small></p></body></html>""" % (e(rep["report_id"]), color, e(rep["report_id"]), e(rep["repository"]), e(rep["commit"]), e(rep["scan_time_utc"]), e(rep["target"]),
        s["decision"], e(s["action"]), s["score_percent"], s["passed"], s["failed"], s["not_evaluated"], rows,
        x["daily_transactions"], x["downtime_hours"], x["affected_transactions"], x["assumed_loss_per_transaction"], "{:,.0f}".format(x["illustrative_exposure"]), e(rep["disclaimer"]))
