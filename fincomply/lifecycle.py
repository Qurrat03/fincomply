"""Finding lifecycle derived from scan history: first detected, open / resolved, and the scan that verified the fix."""
def _key(control_id, f): return (control_id, f.get("file") or "-", f["finding"].split(" in ")[0] if f.get("source") == "trivy" else f["finding"])

def build(reports):
    """reports: list of report dicts, oldest first. Returns list of lifecycle rows."""
    rows = {}
    for idx, rep in enumerate(reports):
        present = set()
        for c in rep["controls"]:
            for f in c["findings"]:
                if not f.get("fails"): continue
                k = _key(c["id"], f); present.add(k)
                r = rows.setdefault(k, {"control": c["id"], "title": c["title"], "severity": c["severity"], "finding": f["finding"], "file": f.get("file") or "-",
                                        "line": f.get("line"), "first_detected": rep["scan_time_utc"], "first_report": rep["report_id"], "status": "Open", "resolved_in": None, "resolved_time": None})
                r["line"] = f.get("line") or r["line"]
                if r["status"] == "Resolved":  # reappeared
                    r["status"] = "Reopened"; r["resolved_in"] = None; r["resolved_time"] = None
                elif r["status"] == "Reopened": pass
        for k, r in rows.items():
            if k not in present and r["status"] in ("Open", "Reopened"):
                r["status"] = "Resolved"; r["resolved_in"] = rep["report_id"]; r["resolved_time"] = rep["scan_time_utc"]
    return list(rows.values())

def summary(rows):
    return {"total": len(rows), "open": sum(1 for r in rows if r["status"] in ("Open", "Reopened")), "resolved": sum(1 for r in rows if r["status"] == "Resolved")}
