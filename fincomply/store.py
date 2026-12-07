"""SQLite store for users, roles and the audit log of administrative actions (scan reports stay as JSON evidence files)."""
import hashlib, hmac, re, secrets, sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "fincomply.db"
ROLES = ["admin", "auditor", "viewer"]
ITER = 200_000

def conn(path=None):
    c = sqlite3.connect(str(path or DB)); c.row_factory = sqlite3.Row; return c

def init(path=None):
    with conn(path) as c:
        c.execute("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, salt TEXT NOT NULL, pwhash TEXT NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL)")
        c.execute("CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, details TEXT)")

def _now(): return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
def _hash(pw, salt): return hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt), ITER).hex()

def audit(actor, action, details="", path=None):
    with conn(path) as c: c.execute("INSERT INTO audit_log (ts, actor, action, details) VALUES (?,?,?,?)", (_now(), actor, action, details))

def audit_rows(limit=300, path=None):
    with conn(path) as c: return [dict(r) for r in c.execute("SELECT ts, actor, action, details FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))]

def user_count(path=None):
    with conn(path) as c: return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]

def validate_new(username, password, role):
    errs = []
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{3,32}", username or ""): errs.append("Username must be 3 to 32 characters (letters, numbers, . _ -).")
    if len(password or "") < 8: errs.append("Password must be at least 8 characters.")
    if role not in ROLES: errs.append("Choose a valid role.")
    return errs

def create_user(username, password, role, actor="system", path=None):
    errs = validate_new(username, password, role)
    if errs: return errs
    salt = secrets.token_hex(16)
    try:
        with conn(path) as c: c.execute("INSERT INTO users (username, salt, pwhash, role, active, created_at) VALUES (?,?,?,?,1,?)", (username, salt, _hash(password, salt), role, _now()))
    except sqlite3.IntegrityError:
        return ["That username already exists."]
    audit(actor, "user_created", "%s (%s)" % (username, role), path)
    return []

def verify(username, password, path=None):
    with conn(path) as c: row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    ok = bool(row) and bool(row["active"]) and hmac.compare_digest(_hash(password, row["salt"]), row["pwhash"])
    audit(username or "unknown", "login_success" if ok else "login_failed", "", path)
    return {"username": row["username"], "role": row["role"]} if ok else None

def list_users(path=None):
    with conn(path) as c: return [dict(r) for r in c.execute("SELECT username, role, active, created_at FROM users ORDER BY created_at")]

def set_active(username, active, actor, path=None):
    users = list_users(path)
    if not active and sum(1 for u in users if u["role"] == "admin" and u["active"] and u["username"] != username) == 0 and any(u["username"] == username and u["role"] == "admin" for u in users):
        return ["At least one active admin is required."]
    with conn(path) as c: c.execute("UPDATE users SET active=? WHERE username=?", (1 if active else 0, username))
    audit(actor, "user_enabled" if active else "user_disabled", username, path)
    return []
