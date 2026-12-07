"""Custom checks for controls that scanners do not map directly. Each returns a list of finding dicts (empty = pass)."""
import re
from pathlib import Path
from .scanners import iter_files

CONFIG_EXT = {".py", ".yaml", ".yml", ".json", ".env", ".cfg", ".ini", ".toml", ".properties", ".conf"}
LOCAL_HOSTS = ("localhost", "127.0.0.1", "0.0.0.0", "::1")

def _rel(p, target): return str(p.relative_to(target)).replace("\\", "/")

def check_root_container(target):
    out = []
    for p in iter_files(target):
        if p.name.lower().startswith("dockerfile"):
            lines = [l.strip() for l in p.read_text(encoding="utf-8", errors="ignore").splitlines()]
            users = [l.split(None, 1)[1].strip() for l in lines if l.upper().startswith("USER ") and len(l.split(None, 1)) > 1]
            if not users:
                out.append({"finding": "No USER instruction: container runs as root by default", "file": _rel(p, target), "line": None})
            elif users[-1].split(":")[0].lower() in ("root", "0"):
                out.append({"finding": "Last USER instruction is root", "file": _rel(p, target), "line": None})
    return out

def check_unpinned_image(target):
    out = []
    for p in iter_files(target):
        if p.name.lower().startswith("dockerfile"):
            for i, l in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", l, re.I)
                if not m: continue
                img = m.group(1)
                if img.lower() == "scratch" or "@sha256:" in img: continue
                tag = img.split(":", 1)[1] if ":" in img.split("/")[-1] else ""
                if tag in ("", "latest"):
                    out.append({"finding": "Base image '%s' is not pinned to a version" % img, "file": _rel(p, target), "line": i})
    return out

def check_insecure_transport(target):
    out = []
    rx = re.compile(r"http://([^\s/\"'<>]+)", re.I)
    for p in iter_files(target, CONFIG_EXT):
        for i, l in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            for m in rx.finditer(l):
                host = m.group(1).split(":")[0].lower()
                if host not in LOCAL_HOSTS:
                    out.append({"finding": "Unencrypted http:// endpoint (%s)" % host, "file": _rel(p, target), "line": i})
            if re.search(r"verify\s*=\s*False", l):
                out.append({"finding": "TLS certificate verification disabled (verify=False)", "file": _rel(p, target), "line": i})
    return out

def check_payment_logging(target):
    py = list(iter_files(target, {".py"}))
    if not py:
        return []
    has = False
    for p in py:
        t = p.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"\bimport logging\b|\bfrom logging\b", t) and re.search(r"\b(logger|logging)\.(info|warning|error|exception|log)\(", t):
            has = True; break
    if has: return []
    return [{"finding": "No logging calls found in application code (no payment-event logging pattern)", "file": None, "line": None}]

# ---------------- added in Milestone 2 (SBP TRM Section 6) ----------------
import yaml
WEAK_VALUES = r"(admin|admin123|password|password123|123456|changeme|root|test|default|postgres|guest)"
DB_PORTS = {"3306", "5432", "27017", "6379", "1433", "1521", "9200", "5984"}
DB_IMAGES = ("postgres", "mysql", "mariadb", "mongo", "redis", "mssql")

def check_default_credentials(target):
    """ACC-01 (SBP 6.B(b)): default or weak literal passwords left in configuration."""
    rx = re.compile(r"""(?i)[\w.-]*(?:password|passwd|pwd)[\w.-]*["']?\s*[:=]\s*["']?%s["']?\s*(?:#.*)?$""" % WEAK_VALUES)
    out = []
    for p in iter_files(target, CONFIG_EXT):
        for i, l in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if "os.getenv" in l or "os.environ" in l or "${" in l: continue
            if rx.search(l.strip().rstrip(",")):
                out.append({"finding": "Default or weak password value left in configuration", "file": _rel(p, target), "line": i})
    return out

def check_db_exposure(target):
    """DB-01 (SBP 6.E(b), 6.C(i)): database ports published to every network interface, or sensitive ports exposed."""
    out = []
    for p in iter_files(target):
        n = p.name.lower()
        if n.startswith("docker-compose") or n.startswith("compose."):
            try: data = yaml.safe_load(p.read_text(encoding="utf-8", errors="ignore")) or {}
            except Exception: continue
            for name, svc in (data.get("services") or {}).items():
                svc = svc or {}
                is_db = any(d in str(svc.get("image", "")).lower() or d in name.lower() for d in DB_IMAGES)
                for port in svc.get("ports") or []:
                    parts = str(port).split(":")
                    if parts[0] in ("127.0.0.1", "localhost"): continue
                    cont = parts[-1].split("/")[0]
                    if is_db or cont in DB_PORTS:
                        out.append({"finding": "Database service '%s' publishes port %s to all network interfaces" % (name, port), "file": _rel(p, target), "line": None})
        if n.startswith("dockerfile"):
            for i, l in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                m = re.match(r"\s*EXPOSE\s+(.*)", l, re.I)
                if m:
                    for tok in m.group(1).split():
                        if tok.split("/")[0] in DB_PORTS or tok.split("/")[0] == "22":
                            out.append({"finding": "Dockerfile exposes sensitive port %s" % tok, "file": _rel(p, target), "line": i})
    return out

PAY_ROUTE = re.compile(r"""@\w+\.route\(\s*["']([^"']*(?:pay|transfer|transaction|refund|withdraw|checkout)[^"']*)["']""", re.I)
AUTH_MARK = re.compile(r"(login_required|jwt_required|require_auth|auth_required|token_required|requires_auth|Authorization|verify_token|check_auth|authenticate)", re.I)

def check_authentication(target):
    """AUTH-01: payment endpoints should show an authentication check (middleware/decorator/header check)."""
    out = []
    for p in iter_files(target, {".py"}):
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        for i, l in enumerate(lines):
            m = PAY_ROUTE.search(l)
            if not m: continue
            start = i
            while start > 0 and lines[start - 1].lstrip().startswith("@"): start -= 1
            end = i + 1
            while end < len(lines) and lines[end].lstrip().startswith("@"): end += 1   # decorators stacked under the route
            while end < len(lines) and not (lines[end].startswith("@") or lines[end].startswith("if __name__")): end += 1
            block = "\n".join(lines[start:end])
            if not AUTH_MARK.search(block):
                dl = next((j for j in range(i, min(len(lines), i + 6)) if lines[j].lstrip().startswith("def ")), i)
                out.append({"finding": "Payment endpoint '%s' has no authentication check" % m.group(1), "file": _rel(p, target), "line": dl + 1})
    return out

# ---------------- added in v3 ----------------
def check_debug_mode(target):
    """CFG-01: debug mode enabled in application code or configuration."""
    out = []
    for p in iter_files(target, CONFIG_EXT):
        for i, l in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if re.search(r"\bdebug\s*=\s*True\b", l) or re.match(r"(?i)\s*[\"']?debug[\"']?\s*:\s*[\"']?(true|1|yes)\b", l):
                out.append({"finding": "Debug mode is enabled", "file": _rel(p, target), "line": i})
    return out

SENSITIVE_WORDS = re.compile(r"(?i)\b(card[_ ]?number|cardno|cvv|cvc|pan|password|passwd|cnic|pin[_ ]?code|secret|account[_ ]?number)\b")
LOG_CALL = re.compile(r"(?i)(\b(logger|logging|log)\.\w+\(|\bprint\()")

def check_sensitive_logging(target):
    """LOG-02: sensitive values passed to logging or print calls."""
    out = []
    for p in iter_files(target, {".py"}):
        for i, l in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            code = l.split("#", 1)[0]
            if LOG_CALL.search(code) and SENSITIVE_WORDS.search(code):
                out.append({"finding": "Sensitive value may be written to logs or console output", "file": _rel(p, target), "line": i})
    return out
