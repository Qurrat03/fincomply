"""Compliance coverage map: how each SBP TRM Section 6 paragraph can be evidenced (Automated / Partial / Planned / Manual)."""
import yaml
def load(path):
    with open(path, encoding="utf-8") as f: return yaml.safe_load(f)["items"]
def summarize(items):
    s = {"total": len(items)}
    for k in ("Automated", "Partial", "Planned", "Manual"): s[k] = sum(1 for i in items if i["assessment"] == k)
    return s
