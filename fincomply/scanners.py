"""Detect layer: runs Gitleaks and Trivy (Docker first, local binary second) plus a built-in secret pattern check."""
import json, os, re, shutil, subprocess
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "reports"}
TEXT_EXT = {".py", ".yaml", ".yml", ".json", ".env", ".cfg", ".ini", ".toml", ".txt", ".js", ".ts", ".properties", ".conf", ""}

def _run(cmd, timeout=900):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "command not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss" % timeout

def docker_ok():
    code, _, _ = _run(["docker", "info"], timeout=30)
    return code == 0

def iter_files(target, exts=None):
    target = Path(target)
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = Path(root) / f
            if exts is None or p.suffix.lower() in exts or p.name in exts:
                yield p

# ---------------- built-in secret patterns (backup for Gitleaks) ----------------
SECRET_PATTERNS = [
    ("Hardcoded credential assignment", re.compile(r"""(?i)(api[_-]?key|secret|token|passw(?:or)?d)\w*\s*[:=]\s*["']([A-Za-z0-9_\-\.=/+]{16,})["']""")),
    ("Stripe-style secret key", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}")),
    ("AWS access key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
]

def builtin_secret_scan(target):
    out = []
    for p in iter_files(target, TEXT_EXT):
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue
        for i, line in enumerate(lines, 1):
            if "os.getenv" in line or "os.environ" in line or "process.env" in line:
                continue
            for name, rx in SECRET_PATTERNS:
                if rx.search(line):
                    out.append({"rule": name, "file": str(p.relative_to(target)).replace("\\", "/"), "line": i, "source": "builtin-pattern"})
                    break
    return out

# ---------------- Gitleaks ----------------
def run_gitleaks(target, outdir):
    """Returns (findings or None, message)."""
    target = Path(target).resolve(); out = Path(outdir).resolve(); out.mkdir(parents=True, exist_ok=True)
    rp = out / "gitleaks.json"
    if rp.exists(): rp.unlink()
    common = ["detect", "--no-git", "--report-format", "json", "--exit-code", "0", "--redact"]
    if docker_ok():
        cmd = ["docker", "run", "--rm", "-v", "%s:/repo:ro" % target, "-v", "%s:/out" % out, "zricethezav/gitleaks:latest"] + common + ["--source", "/repo", "--report-path", "/out/gitleaks.json"]
    elif shutil.which("gitleaks"):
        cmd = ["gitleaks"] + common + ["--source", str(target), "--report-path", str(rp)]
    else:
        return None, "Gitleaks not available (install Docker or the gitleaks binary)"
    code, so, se = _run(cmd)
    if not rp.exists():
        if code == 0:
            return [], "gitleaks ok (no report file written, 0 findings)"
        return None, "gitleaks failed (exit %s): %s" % (code, (se or so)[-300:])
    try:
        data = json.loads(rp.read_text(encoding="utf-8") or "[]") or []
    except Exception as e:
        return None, "gitleaks report unreadable: %s" % e
    findings = []
    for d in data:
        f = (d.get("File") or "").replace("/repo/", "", 1).replace("\\", "/")
        findings.append({"rule": d.get("RuleID") or d.get("Description") or "secret", "file": f, "line": d.get("StartLine"), "source": "gitleaks"})
    return findings, "gitleaks ok"

# ---------------- Trivy ----------------
def parse_trivy(data):
    findings = []
    for res in (data or {}).get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            findings.append({"id": v.get("VulnerabilityID"), "package": v.get("PkgName"), "version": v.get("InstalledVersion"),
                             "fixed": v.get("FixedVersion"), "severity": (v.get("Severity") or "").upper(),
                             "title": v.get("Title") or "", "file": res.get("Target"), "source": "trivy"})
    return findings

def run_trivy(target, outdir, offline=False):
    """Runs Trivy. If the vulnerability database cannot be downloaded, retries with the cached copy (offline mode)."""
    target = Path(target).resolve(); out = Path(outdir).resolve(); out.mkdir(parents=True, exist_ok=True)
    rp = out / "trivy.json"
    if rp.exists(): rp.unlink()
    common = ["fs", "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--format", "json"]
    use_docker = docker_ok()
    if not use_docker and not shutil.which("trivy"):
        return None, "Trivy not available (install Docker or the trivy binary)"
    def build(skip_update):
        extra = ["--skip-db-update"] if skip_update else []
        if use_docker:
            return ["docker", "run", "--rm", "-v", "%s:/src:ro" % target, "-v", "%s:/out" % out, "-v", "fincomply-trivy-cache:/root/.cache/", "aquasec/trivy:latest"] + common + extra + ["--output", "/out/trivy.json", "/src"]
        return ["trivy"] + common + extra + ["--output", str(rp), str(target)]
    note = ""
    code, so, se = _run(build(offline), timeout=1200)
    if offline and rp.exists(): note = " (offline mode: cached vulnerability database)"
    if not rp.exists() and not offline:
        code2, so2, se2 = _run(build(True), timeout=600)
        if rp.exists(): note = " (could not update the vulnerability database, used the cached copy)"
        else: se = (se or so) + " | retry with cached database: " + (se2 or so2)
    if not rp.exists():
        return None, "trivy failed (exit %s): %s" % (code, (se or so)[-300:])
    try:
        return parse_trivy(json.loads(rp.read_text(encoding="utf-8"))), "trivy ok" + note
    except Exception as e:
        return None, "trivy report unreadable: %s" % e

# ---------------- Bandit (Python static analysis) ----------------
BANDIT_MAP = {"B307": "PY-01", "B102": "PY-01", "B602": "PY-02", "B604": "PY-02", "B605": "PY-02",
              "B303": "PY-03", "B324": "PY-03", "B304": "PY-03", "B305": "PY-03"}

def parse_bandit(data, target):
    out = []
    target = Path(target).resolve()
    for r in (data or {}).get("results", []) or []:
        cid = BANDIT_MAP.get(r.get("test_id"))
        if not cid: continue
        fn = r.get("filename", "")
        try: rel = str(Path(fn).resolve().relative_to(target)).replace("\\", "/")
        except Exception: rel = fn.replace("\\", "/")
        out.append({"control": cid, "test_id": r.get("test_id"), "text": r.get("issue_text", ""), "severity": r.get("issue_severity", ""),
                    "file": rel, "line": r.get("line_number"), "source": "bandit"})
    return out

def run_bandit(target, outdir):
    import importlib.util, sys
    target = Path(target).resolve(); out = Path(outdir).resolve(); out.mkdir(parents=True, exist_ok=True)
    rp = out / "bandit.json"
    if rp.exists(): rp.unlink()
    if importlib.util.find_spec("bandit") is None:
        return None, "Bandit not installed (pip install bandit)"
    code, so, se = _run([sys.executable, "-m", "bandit", "-r", str(target), "-f", "json", "-q", "-o", str(rp)], timeout=300)
    if not rp.exists():
        return None, "bandit failed (exit %s): %s" % (code, (se or so)[-300:])
    try:
        return parse_bandit(json.loads(rp.read_text(encoding="utf-8")), target), "bandit ok"
    except Exception as e:
        return None, "bandit report unreadable: %s" % e
