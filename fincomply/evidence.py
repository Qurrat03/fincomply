"""Adds exact code evidence to findings: enclosing function (Python AST), numbered code snippet, redaction of secret values."""
import ast, re
from pathlib import Path

_cache = {}
REDACT_CONTROLS = {"SEC-01", "ACC-01"}

def _read(path):
    if path not in _cache:
        try: _cache[path] = Path(path).read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception: _cache[path] = None
    return _cache[path]

def enclosing_function(path, line):
    try: tree = ast.parse("\n".join(_read(path) or []))
    except Exception: return None
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= line <= (node.end_lineno or node.lineno):
            if best is None or (node.end_lineno - node.lineno) < (best.end_lineno - best.lineno): best = node
    return best.name if best else "module level"

def _redact(text):
    return re.sub(r"""(["'])[^"']{8,}\1""", r"\1<redacted>\1", text)

def _find_package_line(lines, package):
    key = (package or "").lower().replace("_", "-")
    for i, l in enumerate(lines, 1):
        if l.strip().lower().replace("_", "-").startswith(key): return i
    return None

def enrich(finding, control_id, target):
    f = finding.get("file")
    if not f: return finding
    path = Path(target) / f
    lines = _read(str(path))
    if lines is None: return finding
    if finding.get("source") == "trivy" and not finding.get("line"):
        finding["line"] = _find_package_line(lines, finding.get("package"))
    ln = finding.get("line")
    if not ln: return finding
    if path.suffix == ".py":
        finding["function"] = enclosing_function(str(path), ln)
    snippet = []
    for n in range(max(1, ln - 2), min(len(lines), ln + 2) + 1):
        t = lines[n - 1]
        if control_id in REDACT_CONTROLS and n == ln: t = _redact(t)
        snippet.append({"n": n, "text": t.rstrip()[:160], "hit": n == ln})
    finding["snippet"] = snippet
    return finding
