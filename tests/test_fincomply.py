"""Quick checks:  python -m unittest tests.test_fincomply -v"""
import unittest, tempfile
from fincomply import checks, scanners, engine, exposure, evidence, lifecycle, coverage, custom_rules, store

class T(unittest.TestCase):
    def test_custom_checks_bad(self):
        t = "demo-variants/vulnerable"
        self.assertTrue(checks.check_root_container(t)); self.assertTrue(checks.check_unpinned_image(t))
        self.assertTrue(checks.check_insecure_transport(t)); self.assertTrue(checks.check_payment_logging(t))
        self.assertTrue(scanners.builtin_secret_scan(t))
    def test_custom_checks_good(self):
        t = "demo-variants/fixed"
        self.assertFalse(checks.check_root_container(t)); self.assertFalse(checks.check_unpinned_image(t))
        self.assertFalse(checks.check_insecure_transport(t)); self.assertFalse(checks.check_payment_logging(t))
        self.assertFalse(scanners.builtin_secret_scan(t))
    def test_new_checks(self):
        b, g = "demo-variants/vulnerable", "demo-variants/fixed"
        for fn in (checks.check_authentication, checks.check_db_exposure, checks.check_default_credentials):
            self.assertTrue(fn(b), fn.__name__); self.assertFalse(fn(g), fn.__name__)
    def test_v3_checks(self):
        b, g = "demo-variants/vulnerable", "demo-variants/fixed"
        for fn in (checks.check_debug_mode, checks.check_sensitive_logging):
            self.assertTrue(fn(b), fn.__name__); self.assertFalse(fn(g), fn.__name__)
    def test_evidence_function_and_redaction(self):
        f = {"finding": "x", "file": "app.py", "line": 8, "source": "builtin-pattern"}
        evidence.enrich(f, "SEC-01", "demo-variants/vulnerable")
        self.assertIn("<redacted>", [x for x in f["snippet"] if x["hit"]][0]["text"])
        g = {"finding": "x", "file": "app.py", "line": 17, "source": "bandit"}
        evidence.enrich(g, "PY-01", "demo-variants/vulnerable"); self.assertEqual(g["function"], "pay")
    def test_bandit_parser(self):
        d = {"results": [{"test_id": "B307", "issue_text": "t", "issue_severity": "MEDIUM", "filename": "demo-app/app.py", "line_number": 17}, {"test_id": "B404", "filename": "x", "line_number": 1}]}
        r = scanners.parse_bandit(d, "demo-app"); self.assertEqual(len(r), 1); self.assertEqual(r[0]["control"], "PY-01")
    def test_coverage_and_lifecycle(self):
        items = coverage.load("controls/coverage.yaml"); self.assertEqual(coverage.summarize(items)["total"], 49)
        c = lambda st, rid, t: {"report_id": rid, "scan_time_utc": t, "controls": [{"id": "SEC-01", "title": "t", "severity": "Critical", "findings": ([{"finding": "k", "file": "a.py", "fails": True}] if st else [])}]}
        rows = lifecycle.build([c(True, "R1", "t1"), c(False, "R2", "t2")]); self.assertEqual(rows[0]["status"], "Resolved"); self.assertEqual(rows[0]["resolved_in"], "R2")
    def test_trivy_cached_fallback(self):
        import json, tempfile
        from pathlib import Path
        calls = []
        def fake_run(cmd, timeout=900):
            calls.append(cmd)
            if "--skip-db-update" in cmd:
                out = [a for a in cmd if a.endswith("trivy.json") or a.startswith("/out")]
                Path(tempfile.gettempdir(), "fc_out", "trivy.json").write_text(json.dumps({"Results": []}))
                return 0, "", ""
            return 1, "", "failed to download vulnerability DB"
        old_run, old_docker = scanners._run, scanners.docker_ok
        try:
            scanners._run = fake_run; scanners.docker_ok = lambda: True
            res, msg = scanners.run_trivy("demo-variants/fixed", Path(tempfile.gettempdir(), "fc_out"))
        finally:
            scanners._run, scanners.docker_ok = old_run, old_docker
        self.assertEqual(res, []); self.assertIn("cached", msg); self.assertEqual(len(calls), 2)
    def test_custom_rules(self):
        r = custom_rules.new_rule([], "t", title="No print", type="forbidden_text", pattern="print(", regex=False, globs="*.py", severity="Medium", framework="Internal", reference="")
        self.assertEqual(custom_rules.validate(r), [])
        self.assertTrue(custom_rules.run(r, "demo-variants/vulnerable")); self.assertFalse(custom_rules.run(r, "demo-variants/fixed"))
        bad = dict(r, regex=True, pattern="(a+)+$"); self.assertTrue(custom_rules.validate(bad))
        self.assertTrue(custom_rules.validate(dict(r, type="required_file", path="../x")))
        self.assertEqual(custom_rules.to_control(r)["origin"], "custom")
    def test_store_roles_and_audit(self):
        import tempfile, os
        p = os.path.join(tempfile.mkdtemp(), "t.db"); store.init(p)
        self.assertTrue(store.create_user("bob", "short", "viewer", path=p))
        self.assertEqual(store.create_user("alice", "LongEnough1", "admin", "setup", path=p), [])
        self.assertIsNone(store.verify("alice", "wrong", p)); self.assertEqual(store.verify("alice", "LongEnough1", p)["role"], "admin")
        self.assertTrue(store.set_active("alice", False, "alice", p))   # last admin cannot be disabled
        self.assertGreaterEqual(len(store.audit_rows(path=p)), 3)
    def test_trivy_parser(self):
        d = {"Results": [{"Target": "requirements.txt", "Vulnerabilities": [{"VulnerabilityID": "CVE-X", "PkgName": "pyyaml", "InstalledVersion": "5.3", "FixedVersion": "5.4", "Severity": "CRITICAL", "Title": "t"}]}]}
        f = scanners.parse_trivy(d); self.assertEqual(f[0]["severity"], "CRITICAL"); self.assertEqual(f[0]["package"], "pyyaml")
    def test_exposure(self):
        e = exposure.exposure(10000, 2, 500); self.assertAlmostEqual(e["affected_transactions"], 833.33, places=2); self.assertAlmostEqual(e["illustrative_exposure"], 416666.67, places=2)
    def test_decision(self):
        r = [{"status": "FAIL", "severity": "Critical"}]; self.assertEqual(engine.decide(r)["decision"], "BLOCK")
        r = [{"status": "FAIL", "severity": "Medium"}]; self.assertEqual(engine.decide(r)["decision"], "WARN")
        r = [{"status": "PASS", "severity": "High"}]; self.assertEqual(engine.decide(r)["decision"], "PASS")
if __name__ == "__main__": unittest.main()
