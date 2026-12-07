import argparse, os, sys, tempfile
from pathlib import Path
from . import engine, exposure, report, coverage, custom_rules

C = {"PASS": "\033[92m", "WARN": "\033[93m", "BLOCK": "\033[91m", "FAIL": "\033[91m", "NOT_EVALUATED": "\033[90m", "END": "\033[0m"}
def col(t, k): return "%s%s%s" % (C.get(k, ""), t, C["END"]) if sys.stdout.isatty() or os.environ.get("FORCE_COLOR") else t

def main(argv=None):
    ap = argparse.ArgumentParser(prog="fincomply", description="FinComply: Detect -> Map -> Assess -> Enforce -> Evidence")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a project folder")
    s.add_argument("target"); s.add_argument("--controls", default="controls/controls.yaml"); s.add_argument("--reports-dir", default="reports"); s.add_argument("--custom-rules", default="controls/custom_rules.yaml"); s.add_argument("--coverage", default="controls/coverage.yaml")
    s.add_argument("--daily-tx", type=float, default=10000); s.add_argument("--downtime-hours", type=float, default=2.0); s.add_argument("--loss-per-tx", type=float, default=500.0)
    s.add_argument("--offline", action="store_true", help="use the cached Trivy vulnerability database (no download)")
    s.add_argument("--no-fail", action="store_true", help="always exit 0 (do not block the pipeline)")
    a = ap.parse_args(argv)
    target = Path(a.target)
    if not target.is_dir():
        print("Target folder not found: %s" % target); return 2
    controls = engine.load_controls(a.controls) + custom_rules.active_controls(a.custom_rules)
    print("\nFinComply scan of %s ..." % target)
    work = tempfile.mkdtemp(prefix="fincomply_")
    results, status = engine.evaluate(target, controls, work, a.offline)
    summary = engine.decide(results)
    exp = exposure.exposure(a.daily_tx, a.downtime_hours, a.loss_per_tx)
    rep = report.build_report(target, results, summary, status, exp, a.reports_dir, coverage.summarize(coverage.load(a.coverage)))
    jp, hp = report.save_report(rep, a.reports_dir)

    print("\nScanner status: " + "; ".join("%s: %s" % (k, v) for k, v in status.items()))
    print("\n%-8s %-13s %-14s %s" % ("ID", "STATUS", "SEVERITY", "CONTROL"))
    for r in results:
        print("%-8s %s %-14s %s" % (r["id"], col(r["status"].ljust(13), r["status"]), r["severity"], r["title"]))
        for f in r["findings"]:
            if f.get("fails"):
                loc = " (%s%s)" % (f.get("file") or "-", ":%s" % f["line"] if f.get("line") else "")
                print("         - %s%s%s" % (f["finding"], loc, (" in function %s()" % f["function"] if f.get("function") and f["function"] != "module level" else "")))
        if r["status"] == "FAIL":
            print("         Why: %s\n         PCI DSS: %s | SBP TRM: %s\n         Fix: %s" % (r["root_cause"], r["pci_dss"], r["sbp_trm"], r["remediation"]))
    print("\nDECISION: %s | %s" % (col(summary["decision"], summary["decision"]), summary["action"]))
    print("Compliance score: %s%% (passed %s, failed %s, not evaluated %s)" % (summary["score_percent"], summary["passed"], summary["failed"], summary["not_evaluated"]))
    print("Illustrative exposure (scenario only): %.0f affected transactions x Rs %.0f = Rs %s" % (exp["affected_transactions"], exp["assumed_loss_per_transaction"], "{:,.0f}".format(exp["illustrative_exposure"])))
    if "comparison_with_previous" in rep:
        c = rep["comparison_with_previous"]; print("Compared with previous scan: failed %s -> %s; resolved: %s" % (c["previous_failed"], c["current_failed"], ", ".join(c["resolved"]) or "none"))
    print("Evidence saved: %s and %s\n" % (jp, hp))
    gs = os.environ.get("GITHUB_STEP_SUMMARY")
    if gs:
        with open(gs, "a", encoding="utf-8") as f:
            f.write("## FinComply: %s\nScore %s%% | passed %s, failed %s, not evaluated %s\n\n| Control | Status | Severity |\n|---|---|---|\n" % (summary["decision"], summary["score_percent"], summary["passed"], summary["failed"], summary["not_evaluated"]))
            for r in results: f.write("| %s %s | %s | %s |\n" % (r["id"], r["title"], r["status"], r["severity"]))
    if summary["decision"] == "BLOCK" and not a.no_fail: return 1
    return 0
