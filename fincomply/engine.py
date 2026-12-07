"""Map + Assess + Enforce: evaluates controls, assigns risk level and decides PASS / WARN / BLOCK."""
import yaml
from . import scanners, checks, evidence, custom_rules

BLOCKING = ("Critical", "High")

def load_controls(path):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)["controls"]

def evaluate(target, controls, workdir, offline=False):
    status = {}      # scanner -> message
    findings = {c["id"]: [] for c in controls}
    evaluated = {c["id"]: True for c in controls}

    # SEC-01: Gitleaks + built-in patterns (de-duplicated by file and line)
    gl, msg = scanners.run_gitleaks(target, workdir); status["gitleaks"] = msg
    seen = set()
    for f in (gl or []) + scanners.builtin_secret_scan(target):
        key = (f["file"], f["line"])
        if key in seen: continue
        seen.add(key)
        findings["SEC-01"].append({"finding": "Hardcoded credential detected (%s)" % f["rule"], "file": f["file"], "line": f["line"], "source": f["source"], "fails": True})
    status["builtin-secret-pattern"] = "ok"

    # DEP-01: Trivy (critical fails the control, high is advisory)
    tv, msg = scanners.run_trivy(target, workdir, offline); status["trivy"] = msg
    if tv is None:
        evaluated["DEP-01"] = False
    else:
        for v in tv:
            crit = v["severity"] == "CRITICAL"
            findings["DEP-01"].append({"finding": "%s in %s %s (fixed in: %s) [%s]" % (v["id"], v["package"], v["version"], v["fixed"] or "n/a", v["severity"].title()),
                                       "file": v["file"], "line": None, "source": "trivy", "fails": crit})

    # PY-01..03: Bandit (Python static analysis)
    bd, msg = scanners.run_bandit(target, workdir); status["bandit"] = msg
    if bd is None:
        for cid in ("PY-01", "PY-02", "PY-03"): evaluated[cid] = False
    else:
        for b in bd:
            findings[b["control"]].append({"finding": "%s (%s)" % (b["text"].rstrip("."), b["test_id"]), "file": b["file"], "line": b["line"], "source": "bandit", "fails": True})

    custom = {"CON-01": checks.check_root_container, "CON-02": checks.check_unpinned_image,
              "CRY-01": checks.check_insecure_transport, "LOG-01": checks.check_payment_logging,
              "AUTH-01": checks.check_authentication, "DB-01": checks.check_db_exposure, "ACC-01": checks.check_default_credentials,
              "CFG-01": checks.check_debug_mode, "LOG-02": checks.check_sensitive_logging}
    for cid, fn in custom.items():
        for f in fn(target):
            f.update({"source": "custom-check", "fails": True}); findings[cid].append(f)

    for c in controls:
        if c.get("origin") == "custom":
            findings[c["id"]] = custom_rules.run(c["custom_rule"], target)
    for cid, fl in findings.items():
        for f in fl: evidence.enrich(f, cid, target)
    results = []
    for c in controls:
        cid = c["id"]
        if not evaluated[cid]: st = "NOT_EVALUATED"
        else: st = "FAIL" if any(f["fails"] for f in findings[cid]) else "PASS"
        results.append({**c, "status": st, "findings": findings[cid]})
    return results, status

def decide(results):
    failed = [r for r in results if r["status"] == "FAIL"]
    if any(r["severity"] in BLOCKING for r in failed): decision, action = "BLOCK", "Build blocked: a Critical/High control failed"
    elif any(r["severity"] == "Medium" for r in failed): decision, action = "WARN", "Warning: Medium control failed, review required"
    else: decision, action = "PASS", "Build passed: required controls passed"
    ev = [r for r in results if r["status"] != "NOT_EVALUATED"]
    score = round(100.0 * sum(1 for r in ev if r["status"] == "PASS") / len(ev), 1) if ev else 0.0
    return {"decision": decision, "action": action, "score_percent": score,
            "passed": sum(1 for r in results if r["status"] == "PASS"), "failed": len(failed),
            "not_evaluated": sum(1 for r in results if r["status"] == "NOT_EVALUATED")}
