"""Custom policy rules: an admin can add checks from the dashboard (no code). Rules are saved to controls/custom_rules.yaml
so they can be committed to the repository and applied by the pipeline too (policy-as-code)."""
import fnmatch, re, yaml
from datetime import datetime, timezone
from pathlib import Path

TYPES = {
    "forbidden_text": "Text or pattern must NOT appear in files",
    "required_text": "Text or pattern MUST appear in at least one file",
    "required_file": "A file MUST exist in the project",
    "banned_package": "A package must NOT be listed in requirements files",
}
SEVERITIES = ["Critical", "High", "Medium", "Low"]
IMPACT = {"Critical": "High", "High": "High", "Medium": "Medium", "Low": "Low"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "reports"}
MAX_FILE = 1_000_000

def load(path):
    p = Path(path)
    if not p.exists(): return []
    return (yaml.safe_load(p.read_text(encoding="utf-8")) or {}).get("rules", []) or []

def save(path, rules):
    Path(path).write_text("# Custom policy rules created from the FinComply dashboard (admin only). Commit this file so the pipeline applies the same policy.\n" +
                          yaml.safe_dump({"rules": rules}, sort_keys=False, allow_unicode=True, width=200), encoding="utf-8")

def next_id(rules):
    nums = [int(r["id"].split("-")[1]) for r in rules if str(r.get("id", "")).startswith("CUS-") and r["id"].split("-")[1].isdigit()]
    return "CUS-%02d" % (max(nums, default=0) + 1)

_NESTED = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*{]")

def validate(rule):
    errs = []
    t = rule.get("type")
    if not str(rule.get("title", "")).strip(): errs.append("Title is required.")
    if len(str(rule.get("title", ""))) > 120: errs.append("Title is too long (max 120 characters).")
    if t not in TYPES: errs.append("Choose a rule type.")
    if rule.get("severity") not in SEVERITIES: errs.append("Choose a severity.")
    for k in ("framework", "reference", "description", "remediation"):
        if len(str(rule.get(k, ""))) > 300: errs.append("%s is too long (max 300 characters)." % k.title())
    globs = str(rule.get("globs", "")).strip()
    if t in ("forbidden_text", "required_text"):
        pat = str(rule.get("pattern", ""))
        if not pat.strip(): errs.append("Enter the text or pattern to look for.")
        if len(pat) > 200: errs.append("Pattern is too long (max 200 characters).")
        if rule.get("regex"):
            if _NESTED.search(pat): errs.append("This regular expression has nested repetition and could be very slow. Please simplify it.")
            try: re.compile(pat)
            except re.error as e: errs.append("Invalid regular expression: %s" % e)
        if not globs: errs.append("Enter which files to check, for example *.py")
        elif not re.fullmatch(r"[A-Za-z0-9_.*?/\-, ]+", globs): errs.append("File patterns may only contain letters, numbers and . * ? / - , characters.")
    if t == "required_file":
        pth = str(rule.get("path", "")).strip()
        if not pth: errs.append("Enter the required file name, for example SECURITY.md")
        elif ".." in pth or pth.startswith(("/", "\\")) or ":" in pth: errs.append("Use a relative file path without .. or drive letters.")
    if t == "banned_package":
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", str(rule.get("package", "")).strip()): errs.append("Enter a valid package name.")
    return errs

def to_control(rule):
    ref = ": ".join(x for x in (rule.get("framework", "").strip(), rule.get("reference", "").strip()) if x) or "Custom policy"
    return {"id": rule["id"], "title": rule["title"], "tool": "Custom policy rule", "severity": rule["severity"], "category": "Custom Policies",
            "pci_dss": "Custom policy (not mapped to PCI DSS)", "sbp_trm": ref,
            "limit": "Checks only what the rule defines (%s). It does not prove wider compliance." % TYPES[rule["type"]].lower(),
            "root_cause": rule.get("description") or "The project does not meet the custom policy: %s." % rule["title"],
            "remediation": rule.get("remediation") or "Update the project to meet the policy, then re-scan.",
            "impact": {"financial": IMPACT[rule["severity"]], "operational": IMPACT[rule["severity"]], "compliance": "High" if rule["severity"] in ("Critical", "High") else "Medium", "customer_trust": IMPACT[rule["severity"]]},
            "origin": "custom", "custom_rule": rule}

def active_controls(path):
    return [to_control(r) for r in load(path) if r.get("enabled", True)]

def _files(target, globs):
    target = Path(target); pats = [g.strip() for g in str(globs).split(",") if g.strip()]
    import os
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = Path(root) / f; rel = str(p.relative_to(target)).replace("\\", "/")
            if any(fnmatch.fnmatch(f, g) or fnmatch.fnmatch(rel, g) for g in pats):
                try:
                    if p.stat().st_size <= MAX_FILE: yield p, rel
                except OSError: pass

def _matcher(rule):
    pat = str(rule.get("pattern", ""))
    rx = re.compile(pat if rule.get("regex") else re.escape(pat), re.I)
    return rx

def run(rule, target):
    t = rule["type"]; out = []
    if t in ("forbidden_text", "required_text"):
        rx = _matcher(rule); any_file = False; hit_any = False
        for p, rel in _files(target, rule.get("globs", "")):
            any_file = True
            for i, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                if rx.search(line[:2000]):
                    hit_any = True
                    if t == "forbidden_text": out.append({"finding": "Forbidden pattern found: %s" % rule["pattern"][:60], "file": rel, "line": i})
        if t == "required_text" and not hit_any:
            out.append({"finding": ("Required text not found: %s" % rule["pattern"][:60]) if any_file else "No files matching %s were found to check" % rule.get("globs"), "file": None, "line": None})
    elif t == "required_file":
        if not (Path(target) / rule["path"].strip()).exists(): out.append({"finding": "Required file is missing: %s" % rule["path"].strip(), "file": None, "line": None})
    elif t == "banned_package":
        name = rule["package"].strip().lower().replace("_", "-")
        for p, rel in _files(target, "requirements*.txt"):
            for i, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                m = re.match(r"\s*([A-Za-z0-9_.\-]+)", line)
                if m and m.group(1).lower().replace("_", "-") == name:
                    out.append({"finding": "Banned package listed: %s" % rule["package"], "file": rel, "line": i})
    for f in out: f.update({"source": "custom-policy", "fails": True})
    return out

def new_rule(rules, actor, **kw):
    r = {"id": next_id(rules), "enabled": True, "created_by": actor, "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")}
    r.update(kw); return r
