"""FinComply dashboard (v4: roles, policy rules, scan control, audit log).  Run:  python -m streamlit run dashboard/app.py"""
import html, json, shutil, subprocess, sys
from pathlib import Path
import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fincomply import exposure, lifecycle, coverage as cov, store, custom_rules as cr, engine

GREEN, AMBER, RED = "#1B7F4C", "#B7791F", "#A63A32"
RULES_PATH = ROOT / "controls" / "custom_rules.yaml"
e = html.escape

st.set_page_config(page_title="FinComply", layout="wide")
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap');
html, body, [class*="css"] { font-family: 'Plus Jakarta Sans', 'Segoe UI', sans-serif; color: #2D3436; }
.block-container { padding-top: 1rem; max-width: 1280px; }
[data-testid="stSidebar"] { background: #E6F0E9; }
.fc-hero { background: linear-gradient(120deg, #01411C 0%, #0B5A2E 60%, #1B7F4C 100%); color: #fff; border-radius: 12px; padding: 14px 22px; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px; }
.fc-hero h1 { color: #fff; margin: 0; font-size: 1.55rem; } .fc-hero .sub { color: #DDEEE3; font-size: .85rem; }
.fc-chip { display: inline-block; background: rgba(255,255,255,.14); border: 1px solid rgba(255,255,255,.35); color: #fff; border-radius: 20px; padding: 2px 11px; margin-left: 5px; font-size: .75rem; }
.gate { border-radius: 12px; padding: 18px 24px; margin-bottom: 14px; color: #fff; }
.gate h2 { color: #fff; margin: 0; font-size: 1.7rem; } .gate p { margin: 4px 0 0 0; color: #fff; opacity: .92; font-size: .9rem; }
.gate-pass { background: linear-gradient(120deg, #1B7F4C, #2E9462); } .gate-warn { background: linear-gradient(120deg, #B7791F, #CF9238); } .gate-block { background: linear-gradient(120deg, #8E2F28, #A63A32); }
.fc-card { background: #fff; border: 1px solid #C9DCCF; border-top: 4px solid #1B7F4C; border-radius: 10px; padding: 12px 16px; height: 100%; }
.fc-card .lab { color: #5F6B66; font-size: .74rem; text-transform: uppercase; letter-spacing: .6px; }
.fc-card .val { font-size: 1.7rem; font-weight: 700; color: #01411C; line-height: 1.25; } .fc-card .sub { color: #5F6B66; font-size: .8rem; }
.fc-card.warn { border-top-color: #B7791F; } .fc-card.bad { border-top-color: #A63A32; } .fc-card.bad .val { color: #A63A32; } .fc-card.warn .val { color: #B7791F; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 12px; font-size: .74rem; font-weight: 600; color: #fff; }
.b-pass { background: #1B7F4C; } .b-fail { background: #A63A32; } .b-warn { background: #B7791F; } .b-ne { background: #8A9690; }
.sev-Critical { color: #A63A32; font-weight: 700; } .sev-High { color: #B7791F; font-weight: 700; } .sev-Medium { color: #5F6B66; font-weight: 600; } .sev-Low { color: #8A9690; }
table.fc { border-collapse: collapse; width: 100%; background: #fff; border: 1px solid #C9DCCF; }
table.fc th { background: #01411C; color: #fff; text-align: left; padding: 8px 11px; font-size: .8rem; font-weight: 600; }
table.fc td { padding: 8px 11px; border-top: 1px solid #E3EEE6; font-size: .84rem; vertical-align: top; }
table.fc tr.cat td { background: #DDEEE3; color: #01411C; font-weight: 700; font-size: .8rem; letter-spacing: .3px; }
.fc-note { background: #F3F8F4; border-left: 5px solid #1B7F4C; padding: 9px 13px; border-radius: 6px; font-size: .86rem; margin: 8px 0; }
.fc-detail { background: #fff; border: 1px solid #C9DCCF; border-radius: 10px; padding: 12px 16px; margin-bottom: 8px; }
.fc-detail h4 { margin: 0 0 6px 0; color: #01411C; } .fc-detail .k { color: #1B7F4C; font-weight: 700; }
.code { background: #FBFDFB; border: 1px solid #C9DCCF; border-radius: 8px; margin: 6px 0 10px 0; overflow: hidden; }
.code .loc { background: #E6F0E9; color: #01411C; font-size: .78rem; font-weight: 600; padding: 5px 12px; }
.code pre, .code [data-testid="stMarkdownPre"] { margin: 0; padding: 8px 12px; font-family: Consolas, 'Courier New', monospace; font-size: .78rem; color: #2D3436; white-space: pre-wrap; background: transparent; }
.code pre span, .code [data-testid="stMarkdownPre"] span { display: block; min-height: 1.2em; white-space: pre-wrap; }
.code .hit { background: #F4DCD9; font-weight: 700; } .code .ok { background: #DDEEE3; }
.fix2 { display: flex; gap: 10px; } .fix2 > div { flex: 1; }
</style>
""", unsafe_allow_html=True)

store.init()
ss = st.session_state
ss.setdefault("user", None); ss.setdefault("fails", 0)

def badge(status):
    cls = {"PASS": "b-pass", "FAIL": "b-fail", "WARN": "b-warn", "BLOCK": "b-fail", "NOT_EVALUATED": "b-ne"}[status]
    return '<span class="badge %s">%s</span>' % (cls, status.replace("_", " "))
def card(label, value, sub="", kind=""):
    return '<div class="fc-card %s"><div class="lab">%s</div><div class="val">%s</div><div class="sub">%s</div></div>' % (kind, e(label), value, e(sub))
def table(head, rows): return "<table class='fc'><tr>%s</tr>%s</table>" % ("".join("<th>%s</th>" % h for h in head), rows)
def note(t): st.markdown('<div class="fc-note">%s</div>' % t, unsafe_allow_html=True)
def is_admin(): return ss.user and ss.user["role"] == "admin"

def hero(user=None):
    right = '<span class="fc-chip">%s</span><span class="fc-chip">%s</span>' % (e(user["username"]), e(user["role"].upper())) if user else ""
    steps = "".join('<span class="fc-chip">%s</span>' % s for s in ["Detect", "Map", "Assess", "Enforce", "Evidence"])
    st.markdown('<div class="fc-hero"><div><h1>FinComply</h1><div class="sub">Compliance-as-Code for fintech applications · selected SBP TRM and PCI DSS control areas</div></div><div>%s%s</div></div>' % (steps, right), unsafe_allow_html=True)

# ---------------------------------------------------------------- authentication
if store.user_count() == 0:
    hero()
    st.subheader("First-time setup: create the administrator account")
    note("No accounts exist yet. The administrator can set policy rules, run scans and manage users. Other roles: <b>auditor</b> (read-only plus audit log) and <b>viewer</b> (read-only).")
    with st.form("setup"):
        u = st.text_input("Administrator username"); p1 = st.text_input("Password (min 8 characters)", type="password"); p2 = st.text_input("Confirm password", type="password")
        if st.form_submit_button("Create administrator"):
            errs = store.create_user(u, p1, "admin", "setup") if p1 == p2 else ["Passwords do not match."]
            if errs: st.error(" ".join(errs))
            else: st.success("Administrator created. Please sign in."); st.rerun()
    st.stop()
if not ss.user:
    hero()
    c1, c2, c3 = st.columns([1, 1.2, 1])
    with c2:
        st.subheader("Sign in")
        if ss.fails >= 5: st.error("Too many failed attempts in this session. Please refresh the page and try again later.")
        else:
            with st.form("login"):
                u = st.text_input("Username"); p = st.text_input("Password", type="password")
                if st.form_submit_button("Sign in"):
                    user = store.verify(u, p)
                    if user: ss.user = user; ss.fails = 0; st.rerun()
                    else: ss.fails += 1; st.error("Invalid username or password.")
    st.stop()

# ---------------------------------------------------------------- data helpers
CATS = ["Secrets & Access", "Code Security", "Dependencies", "Configuration & Infrastructure", "Logging & Audit", "Custom Policies", "Other"]

def load_reports():
    files = sorted((ROOT / "reports").glob("report_*.json"), key=lambda p: p.stat().st_mtime)
    return files, [json.loads(f.read_text(encoding="utf-8")) for f in files]

def current_report():
    files, reports = load_reports()
    if not reports:
        note("No scans yet. " + ("Go to <b>Scan Control</b> to run the first scan, or run <code>python -m fincomply scan demo-app</code>." if is_admin() else "Ask an administrator to run a scan."))
        st.stop()
    labels = ["%s | %s | %s" % (r["scan_time_utc"], r["summary"]["decision"], r["report_id"]) for r in reports]
    ss.setdefault("scan_idx", len(reports) - 1)
    ss.scan_idx = min(ss.scan_idx, len(reports) - 1)
    c1, c2 = st.columns([3, 2])
    pick = c1.selectbox("Scan report", range(len(reports)), index=ss.scan_idx, format_func=lambda i: labels[i], key="scan_pick")
    ss.scan_idx = pick; rep = reports[pick]
    c2.markdown("<div style='padding-top:1.9rem;font-size:.85rem;color:#5F6B66'>Repository <b>%s</b> · commit <b>%s</b> · target <b>%s</b></div>" % (e(rep["repository"]), e(rep["commit"]), e(rep["target"])), unsafe_allow_html=True)
    return rep, pick, reports, files

# ---------------------------------------------------------------- monitor pages
def overview():
    rep, idx, reports, files = current_report(); s = rep["summary"]; d = s["decision"]
    title = {"PASS": "Release approved", "WARN": "Release with warnings", "BLOCK": "Release blocked"}[d]
    st.markdown('<div class="gate gate-%s"><h2>%s</h2><p>%s · scan time %s UTC · score %s%%</p></div>' % ({"PASS": "pass", "WARN": "warn", "BLOCK": "block"}[d], title, e(s["action"]), e(rep["scan_time_utc"]), s["score_percent"]), unsafe_allow_html=True)
    ch = [r for r in rep["controls"] if r["status"] == "FAIL" and r["severity"] in ("Critical", "High")]
    c = st.columns(4)
    c[0].markdown(card("Controls evaluated", str(s["passed"] + s["failed"]), "%s not evaluated" % s["not_evaluated"] if s["not_evaluated"] else "all scanners ran"), unsafe_allow_html=True)
    c[1].markdown(card("Failed controls", str(s["failed"]), "selected controls", "bad" if s["failed"] else ""), unsafe_allow_html=True)
    c[2].markdown(card("Critical / High failed", str(len(ch)), "these block the release", "bad" if ch else ""), unsafe_allow_html=True)
    c[3].markdown(card("Compliance score", "%s%%" % s["score_percent"], "evaluated selected controls"), unsafe_allow_html=True)
    st.markdown("<br>", unsafe_allow_html=True)
    left, right = st.columns([3, 2])
    with left:
        st.markdown("##### Controls by category")
        rows = ""
        for cat in CATS:
            items = [r for r in rep["controls"] if r.get("category", "Other") == cat]
            if not items: continue
            okc = sum(1 for r in items if r["status"] == "PASS")
            rows += "<tr class='cat'><td colspan='4'>%s &nbsp; <span style='font-weight:400'>%s of %s passed</span></td></tr>" % (e(cat), okc, len(items))
            rows += "".join("<tr><td><b>%s</b></td><td>%s</td><td class='sev-%s'>%s</td><td>%s</td></tr>" % (e(r["id"]), e(r["title"]), r["severity"], r["severity"], badge(r["status"])) for r in items)
        st.markdown(table(["ID", "Control", "Severity", "Status"], rows), unsafe_allow_html=True)
    with right:
        st.markdown("##### Failed controls by severity")
        sev = pd.DataFrame([{"Severity": sv, "Failed": sum(1 for r in rep["controls"] if r["status"] == "FAIL" and r["severity"] == sv)} for sv in ["Critical", "High", "Medium", "Low"]])
        chart = alt.Chart(sev).mark_bar(cornerRadiusTopRight=4, cornerRadiusBottomRight=4).encode(y=alt.Y("Severity:N", sort=None), x=alt.X("Failed:Q", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color("Severity:N", legend=None, scale=alt.Scale(domain=["Critical", "High", "Medium", "Low"], range=["#8E2F28", "#B7791F", "#8A9690", "#C9DCCF"]))).properties(height=150)
        if sev["Failed"].sum() == 0: note("No failed controls in this scan.")
        else: st.altair_chart(chart, width="stretch")
        st.markdown("##### Scan history")
        hist = pd.DataFrame([{"Scan": r["scan_time_utc"], "Failed controls": r["summary"]["failed"], "Decision": r["summary"]["decision"]} for r in reports])
        h = alt.Chart(hist).mark_bar(size=26, cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(x=alt.X("Scan:N", sort=None, axis=alt.Axis(labelAngle=-30, labelLimit=90)), y=alt.Y("Failed controls:Q", axis=alt.Axis(tickMinStep=1)),
            color=alt.Color("Decision:N", scale=alt.Scale(domain=["PASS", "WARN", "BLOCK"], range=[GREEN, AMBER, RED])), tooltip=["Scan", "Failed controls", "Decision"]).properties(height=200)
        st.altair_chart(h, width="stretch")

def findings():
    rep, idx, reports, files = current_report()
    failed = [c for c in rep["controls"] if c["status"] == "FAIL"]
    if not failed:
        note("<b>No failed controls</b> in this scan. All evaluated selected controls passed.")
    else:
        left, right = st.columns([1, 2.4])
        with left:
            st.markdown("##### Failed controls (%s)" % len(failed))
            pick = st.radio("Failed controls", range(len(failed)), format_func=lambda i: "%s · %s · %s" % (failed[i]["id"], failed[i]["severity"], failed[i]["title"][:34]), label_visibility="collapsed")
        c = failed[pick]
        with right:
            st.markdown("""<div class="fc-detail"><h4>%s &nbsp; %s &nbsp; %s &nbsp; <span class="sev-%s">%s</span></h4>
<p><span class="k">Why it failed:</span> %s</p>
<p><span class="k">Potential PCI DSS relevance:</span> %s<br><span class="k">SBP / policy reference:</span> %s</p></div>""" % (e(c["id"]), e(c["title"]), badge("FAIL"), c["severity"], c["severity"], e(c["root_cause"]), e(c["pci_dss"]), e(c["sbp_trm"])), unsafe_allow_html=True)
            fl = [f for f in c["findings"] if f.get("fails")]
            for f in fl[:6]:
                loc = "%s%s%s" % (f.get("file") or "-", (" · line %s" % f["line"]) if f.get("line") else "", (" · function %s()" % f["function"]) if f.get("function") and f["function"] != "module level" else (" · module level" if f.get("function") else ""))
                st.markdown("**%s**" % f["finding"])
                if f.get("snippet"):
                    code = "".join('<span class="%s">%s  %s</span>' % ("hit" if x["hit"] else "", str(x["n"]).rjust(3), e(x["text"])) for x in f["snippet"])
                    st.markdown('<div class="code"><div class="loc">%s</div><pre>%s</pre></div>' % (e(loc), code), unsafe_allow_html=True)
                else:
                    st.markdown('<div class="code"><div class="loc">%s</div></div>' % e(loc), unsafe_allow_html=True)
            if len(fl) > 6: st.caption("%s more findings for this control are in the evidence report." % (len(fl) - 6))
            fx = c.get("fix_example")
            if fx:
                st.markdown('<div class="fix2"><div class="code"><div class="loc">Before (typical issue)</div><pre>%s</pre></div><div class="code"><div class="loc">After (recommended)</div><pre><span class="ok">%s</span></pre></div></div>' % (e(fx["before"]), e(fx["after"])), unsafe_allow_html=True)
            note("<b>Recommended fix:</b> %s<br><b>Limit of this automated check:</b> %s" % (e(c["remediation"]), e(c["limit"])))
    ne = [c for c in rep["controls"] if c["status"] == "NOT_EVALUATED"]
    if ne: st.warning("Not evaluated: " + ", ".join(c["id"] for c in ne) + ". See scanner status in Audit Evidence.")

def coverage_page():
    st.subheader("SBP TRM Section 6: what software can and cannot evidence")
    items = cov.load(ROOT / "controls" / "coverage.yaml"); cs = cov.summarize(items)
    m = st.columns(5)
    m[0].markdown(card("Paragraphs assessed", str(cs["total"]), "SBP TRM Section 6"), unsafe_allow_html=True)
    m[1].markdown(card("Automated", str(cs["Automated"]), "check built, direct"), unsafe_allow_html=True)
    m[2].markdown(card("Partial", str(cs["Partial"]), "supporting evidence only"), unsafe_allow_html=True)
    m[3].markdown(card("Planned", str(cs["Planned"]), "can be automated later", "warn"), unsafe_allow_html=True)
    m[4].markdown(card("Manual", str(cs["Manual"]), "needs people and policy", "bad"), unsafe_allow_html=True)
    note("<b>%s of %s paragraphs</b> have at least some automated technical evidence (Automated + Partial). This is a <b>coverage view, not a compliance percentage</b>: most of the framework is governance, process and operational evidence that code scanning cannot see." % (cs["Automated"] + cs["Partial"], cs["total"]))
    pick = st.multiselect("Show", ["Automated", "Partial", "Planned", "Manual"], default=["Automated", "Partial", "Planned", "Manual"])
    cls = {"Automated": "b-pass", "Partial": "b-warn", "Planned": "b-ne", "Manual": "b-fail"}
    rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td><span class='badge %s'>%s</span></td><td>%s</td><td>%s</td></tr>" % (e(i["id"]), e(i["requirement"]), cls[i["assessment"]], i["assessment"], e(", ".join(i["controls"]) or "-"), e(i["note"])) for i in items if i["assessment"] in pick)
    st.markdown(table(["SBP paragraph", "Requirement (paraphrased)", "Assessment", "FinComply controls", "Note"], rows), unsafe_allow_html=True)

def remediation_page():
    files, reports = load_reports()
    st.subheader("Remediation tracker (from scan history)")
    life = lifecycle.build(reports); ls = lifecycle.summary(life)
    m = st.columns(3)
    m[0].markdown(card("Findings tracked", str(ls["total"]), "across all scans"), unsafe_allow_html=True)
    m[1].markdown(card("Open", str(ls["open"]), "still present in latest scan", "bad" if ls["open"] else ""), unsafe_allow_html=True)
    m[2].markdown(card("Resolved", str(ls["resolved"]), "verified by a later scan"), unsafe_allow_html=True)
    note("A finding is <b>Resolved</b> only when a later scan no longer reports it, which is the verification step. Assigning owners and due dates is planned future work.")
    if life:
        scls = {"Open": "b-fail", "Reopened": "b-fail", "Resolved": "b-pass"}
        rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td>%s%s</td><td>%s</td><td class='sev-%s'>%s</td><td><span class='badge %s'>%s</span></td><td>%s</td></tr>" % (e(r["control"]), e(r["finding"][:90]), e(r["file"]), (":%s" % r["line"]) if r["line"] else "", r["first_detected"], r["severity"], r["severity"], scls[r["status"]], r["status"], e(r["resolved_in"] or "-")) for r in life)
        st.markdown(table(["Control", "Finding", "Location", "First detected (UTC)", "Severity", "Status", "Verified in scan"], rows), unsafe_allow_html=True)

# ---------------------------------------------------------------- report pages
def mapping_page():
    rep, idx, reports, files = current_report()
    st.subheader("Control mapping")
    note("Mappings show the control <b>area</b> each automated check supports. They do not mean SBP or PCI DSS requires these specific tools, and a PASS does not mean full compliance. SBP references are paragraph numbers of Section 6 of the TRM Framework annex (PSP&amp;OD Circular No. 04 of 2025). Custom rules show the policy source entered by the administrator.")
    rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (e(c["id"]), e(c["title"]), e(c["tool"]), e(c["pci_dss"]), e(c["sbp_trm"]), e(c["limit"])) for c in rep["controls"])
    st.markdown(table(["ID", "Control", "Tool", "Potential PCI DSS relevance", "SBP TRM area / policy source", "Limit of the check"], rows), unsafe_allow_html=True)

def financial_page():
    rep, idx, reports, files = current_report()
    st.subheader("Business impact and illustrative financial exposure")
    note("Scenario-based estimate. <b>Actual financial loss is not measured.</b> Values are user-defined assumptions.")
    a, b, c = st.columns(3)
    dtx = a.number_input("Transactions per day", 100, 10_000_000, int(rep["financial_exposure"]["daily_transactions"]), step=500)
    h = b.slider("Assumed downtime (hours)", 0.5, 24.0, float(rep["financial_exposure"]["downtime_hours"]), 0.5)
    l = c.number_input("Assumed loss per transaction (Rs)", 1, 1_000_000, int(rep["financial_exposure"]["assumed_loss_per_transaction"]), step=50)
    x = exposure.exposure(dtx, h, l)
    m = st.columns(4)
    m[0].markdown(card("Actual financial loss", "Not measured", "no real loss is claimed"), unsafe_allow_html=True)
    m[1].markdown(card("Affected transactions", "{:,.0f}".format(x["affected_transactions"]), "calculated"), unsafe_allow_html=True)
    m[2].markdown(card("Loss per transaction", "Rs {:,.0f}".format(l), "user-defined assumption"), unsafe_allow_html=True)
    m[3].markdown(card("Illustrative exposure", "Rs {:,.0f}".format(x["illustrative_exposure"]), "scenario only", "warn"), unsafe_allow_html=True)
    st.latex(r"N_a = N_d \times \frac{H}{24} \qquad X = N_a \times L")
    failed = [c for c in rep["controls"] if c["status"] == "FAIL"]
    if failed:
        st.markdown("##### Business risk of failed controls")
        rows = "".join("<tr><td><b>%s</b> %s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (e(c["id"]), e(c["title"]), c["impact"]["financial"], c["impact"]["operational"], c["impact"]["compliance"], c["impact"]["customer_trust"], "Immediate" if c["severity"] in ("Critical", "High") else "Planned") for c in failed)
        st.markdown(table(["Control", "Financial", "Operational", "Compliance", "Customer trust", "Priority"], rows), unsafe_allow_html=True)
    else:
        note("No failed controls, so no business risk is flagged for this scan.")

def evidence_page():
    rep, idx, reports, files = current_report()
    st.subheader("Audit evidence")
    st.markdown("**Report ID:** %s  \n**Commit:** %s  \n**Scan time (UTC):** %s  \n**Scanner status:** %s" % (rep["report_id"], rep["commit"], rep["scan_time_utc"], "; ".join("%s: %s" % (k, v) for k, v in rep["scanner_status"].items())))
    if "comparison_with_previous" in rep:
        k = rep["comparison_with_previous"]
        note("<b>Compared with previous scan</b> (%s): failed controls %s → %s. Resolved: %s. New failures: %s." % (e(k["previous_report"]), k["previous_failed"], k["current_failed"], e(", ".join(k["resolved"]) or "none"), e(", ".join(k["new_failures"]) or "none")))
    rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s%%</td><td>%s</td></tr>" % (e(r["report_id"]), r["scan_time_utc"], e(r["commit"]), badge(r["summary"]["decision"]), r["summary"]["score_percent"], r["summary"]["failed"]) for r in reversed(reports))
    st.markdown(table(["Report ID", "Time (UTC)", "Commit", "Decision", "Score", "Failed"], rows) + "<br>", unsafe_allow_html=True)
    jf = files[idx]; hf = jf.with_suffix(".html"); sf = jf.with_suffix(".sarif")
    c1, c2, c3 = st.columns(3)
    c1.download_button("Download JSON evidence", jf.read_bytes(), file_name=jf.name, mime="application/json")
    if hf.exists(): c2.download_button("Download HTML report", hf.read_bytes(), file_name=hf.name, mime="text/html")
    if sf.exists(): c3.download_button("Download SARIF", sf.read_bytes(), file_name=sf.name, mime="application/json")

# ---------------------------------------------------------------- govern pages
def policy_page():
    st.subheader("Policy rules")
    controls = engine.load_controls(ROOT / "controls" / "controls.yaml"); custom = cr.load(RULES_PATH)
    note("<b>Built-in controls</b> are mapped to SBP TRM Section 6 and PCI DSS areas. <b>Custom rules</b> let an administrator add organization-specific checks without changing code. They are saved to <code>controls/custom_rules.yaml</code>: commit that file so the pipeline applies the same policy.")
    tabs = st.tabs(["Active policy", "Add custom rule"]) if is_admin() else st.tabs(["Active policy"])
    with tabs[0]:
        rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td class='sev-%s'>%s</td><td>%s</td></tr>" % (e(c["id"]), e(c.get("category", "")), e(c["title"]), c["severity"], c["severity"], e(c["sbp_trm"])) for c in controls)
        st.markdown("##### Built-in controls (%s)" % len(controls)); st.markdown(table(["ID", "Category", "Control", "Severity", "SBP reference"], rows), unsafe_allow_html=True)
        st.markdown("##### Custom rules (%s)" % len(custom))
        if custom:
            rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td class='sev-%s'>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (e(r["id"]), e(r["title"]), e(cr.TYPES.get(r["type"], r["type"])), r["severity"], r["severity"], e(r.get("framework", "")), "<span class='badge b-pass'>ENABLED</span>" if r.get("enabled", True) else "<span class='badge b-ne'>DISABLED</span>", e("%s, %s" % (r.get("created_by", ""), r.get("created_at", "")))) for r in custom)
            st.markdown(table(["ID", "Title", "Rule type", "Severity", "Source", "Status", "Created by"], rows), unsafe_allow_html=True)
            if is_admin():
                st.markdown("##### Manage a custom rule")
                c1, c2, c3 = st.columns([2, 1.3, 1])
                rid = c1.selectbox("Rule", [r["id"] for r in custom], format_func=lambda i: "%s · %s" % (i, next(r["title"] for r in custom if r["id"] == i)))
                act = c2.radio("Action", ["Enable", "Disable", "Delete"], horizontal=True)
                sure = st.checkbox("I confirm this change to the policy")
                if c3.button("Apply") and sure:
                    r = next(x for x in custom if x["id"] == rid)
                    if act == "Delete": custom = [x for x in custom if x["id"] != rid]
                    else: r["enabled"] = (act == "Enable")
                    cr.save(RULES_PATH, custom); store.audit(ss.user["username"], "rule_%s" % act.lower(), "%s %s" % (rid, r["title"]))
                    st.success("Rule %s: %s." % (rid, act.lower() + "d")); st.rerun()
                elif c3.button("Apply ") : st.warning("Tick the confirmation box first.")
        else:
            note("No custom rules yet." + (" Use the <b>Add custom rule</b> tab to create one." if is_admin() else ""))
    if is_admin():
        with tabs[1]:
            st.markdown("##### Add a custom rule")
            rtype = st.selectbox("What should the rule check?", list(cr.TYPES), format_func=lambda t: cr.TYPES[t])
            with st.form("add_rule"):
                title = st.text_input("Rule title", placeholder="e.g. No console printing in production code")
                c1, c2 = st.columns(2)
                framework = c1.text_input("Policy source", value="Internal policy", help="For example Internal policy, SBP regulation, PCI DSS, client requirement")
                reference = c2.text_input("Reference (optional)", placeholder="e.g. Coding standard 4.2")
                pattern = path = package = globs = ""; regex = False
                if rtype in ("forbidden_text", "required_text"):
                    pattern = st.text_input("Text or pattern to look for", placeholder="e.g. print(")
                    globs = st.text_input("Files to check", value="*.py", help="Comma-separated, for example *.py, *.yaml")
                    regex = st.checkbox("Treat as regular expression (advanced)")
                elif rtype == "required_file": path = st.text_input("Required file", placeholder="e.g. SECURITY.md")
                else: package = st.text_input("Package name", placeholder="e.g. pycrypto")
                severity = st.selectbox("Severity", cr.SEVERITIES, index=2, help="Critical and High block the build; Medium warns; Low is recorded.")
                remediation = st.text_area("How to fix it (shown to developers)", height=70)
                description = st.text_input("Why it matters (optional)")
                test_dir = st.text_input("Folder to test the rule on", value="demo-app")
                b1, b2 = st.columns(2)
                test = b1.form_submit_button("Test rule"); save = b2.form_submit_button("Save rule")
            if test or save:
                rules = cr.load(RULES_PATH)
                rule = cr.new_rule(rules, ss.user["username"], title=title.strip(), type=rtype, pattern=pattern, regex=regex, globs=globs, path=path, package=package,
                                   severity=severity, framework=framework.strip(), reference=reference.strip(), remediation=remediation.strip(), description=description.strip())
                errs = cr.validate(rule)
                if errs: st.error(" ".join(errs))
                elif test:
                    td = (ROOT / test_dir).resolve()
                    if ROOT not in td.parents and td != ROOT or not td.is_dir(): st.error("Choose a folder inside the project.")
                    else:
                        res = cr.run(rule, td)
                        if res: st.warning("This rule would FAIL on %s with %s finding(s):" % (test_dir, len(res))); st.dataframe(pd.DataFrame([{"Finding": f["finding"], "File": f.get("file"), "Line": f.get("line")} for f in res]), width="stretch", hide_index=True)
                        else: st.success("This rule would PASS on %s." % test_dir)
                else:
                    rules.append(rule); cr.save(RULES_PATH, rules)
                    store.audit(ss.user["username"], "rule_created", "%s %s (%s, %s)" % (rule["id"], rule["title"], rule["type"], rule["severity"]))
                    st.success("Rule %s saved. It will be applied on the next scan." % rule["id"])

def scan_page():
    st.subheader("Scan control")
    note("Administrators can run a scan from here. Results appear in all other pages as the newest scan.")
    c1, c2 = st.columns([3, 1])
    target = c1.text_input("Project folder to scan (inside this project)", value="demo-app")
    offline = c2.checkbox("Offline mode", help="Use the cached Trivy vulnerability database")
    if st.button("Run scan now", type="primary"):
        td = (ROOT / target).resolve()
        if (ROOT not in td.parents) or not td.is_dir(): st.error("Choose an existing folder inside the project.")
        else:
            with st.spinner("Scanning (the first run can take a few minutes)..."):
                cmd = [sys.executable, "-m", "fincomply", "scan", str(td.relative_to(ROOT)), "--no-fail"] + (["--offline"] if offline else [])
                try: p = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=1500); out = (p.stdout or "") + (p.stderr or "")
                except subprocess.TimeoutExpired: out = "Scan timed out."
            store.audit(ss.user["username"], "scan_run", "%s%s" % (target, " (offline)" if offline else ""))
            ss.pop("scan_idx", None)
            st.success("Scan finished. Open Overview to see the result."); st.code(out[-6000:], language="text")
    st.markdown("##### Demo application")
    note("Switch the sample payment app between its insecure and fixed versions, then run a scan. Used for the exhibition demo.")
    b1, b2 = st.columns(2)
    for col, label, variant in ((b1, "Load insecure demo app", "vulnerable"), (b2, "Load fixed demo app", "fixed")):
        if col.button(label):
            src = ROOT / "demo-variants" / variant
            if src.is_dir():
                shutil.rmtree(ROOT / "demo-app", ignore_errors=True); shutil.copytree(src, ROOT / "demo-app")
                store.audit(ss.user["username"], "demo_app_switched", variant); col.success("demo-app is now the %s version." % variant)
            else: col.error("demo-variants folder not found.")

def users_page():
    st.subheader("Users and roles")
    note("<b>admin</b>: policy rules, scans, users. <b>auditor</b>: read-only plus audit log. <b>viewer</b>: read-only dashboard. Passwords are stored as salted PBKDF2 hashes in a local SQLite file. This is prototype-level access control; a production deployment would use the organization's single sign-on.")
    with st.form("new_user"):
        c = st.columns(3); u = c[0].text_input("Username"); p = c[1].text_input("Password (min 8)", type="password"); r = c[2].selectbox("Role", store.ROLES, index=2)
        if st.form_submit_button("Create user"):
            errs = store.create_user(u, p, r, ss.user["username"])
            if errs: st.error(" ".join(errs))
            else: st.success("User %s created." % u); st.rerun()
    users = store.list_users()
    rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (e(x["username"]), e(x["role"]), "<span class='badge b-pass'>ACTIVE</span>" if x["active"] else "<span class='badge b-ne'>DISABLED</span>", e(x["created_at"])) for x in users)
    st.markdown(table(["Username", "Role", "Status", "Created (UTC)"], rows), unsafe_allow_html=True)
    c1, c2, c3 = st.columns([2, 1.2, 1])
    who = c1.selectbox("User", [x["username"] for x in users]); act = c2.radio("Action", ["Enable", "Disable"], horizontal=True)
    if c3.button("Apply user change"):
        errs = store.set_active(who, act == "Enable", ss.user["username"])
        if errs: st.error(" ".join(errs))
        else: st.success("%s %sd." % (who, act.lower())); st.rerun()

def audit_page():
    st.subheader("Audit log")
    note("Every sign-in, user change, policy change and scan run from the dashboard is recorded here with who did it and when.")
    rows = "".join("<tr><td>%s</td><td><b>%s</b></td><td>%s</td><td>%s</td></tr>" % (e(r["ts"]), e(r["actor"]), e(r["action"]), e(r["details"] or "")) for r in store.audit_rows())
    st.markdown(table(["Time (UTC)", "Actor", "Action", "Details"], rows), unsafe_allow_html=True)

# ---------------------------------------------------------------- navigation
hero(ss.user)
P = st.Page
nav = {"Monitor": [P(overview, title="Overview", default=True), P(findings, title="Findings"), P(coverage_page, title="Coverage"), P(remediation_page, title="Remediation")],
       "Reports": [P(mapping_page, title="Control Mapping"), P(financial_page, title="Financial Risk"), P(evidence_page, title="Audit Evidence")]}
govern = [P(policy_page, title="Policy Rules")]
if is_admin(): govern += [P(scan_page, title="Scan Control"), P(users_page, title="Users")]
if ss.user["role"] in ("admin", "auditor"): govern.append(P(audit_page, title="Audit Log"))
nav["Govern"] = govern
pg = st.navigation({"Monitor": nav["Monitor"], "Govern": nav["Govern"], "Reports": nav["Reports"]})
with st.sidebar:
    st.markdown("---")
    st.markdown("**Signed in as** %s  \n<span class='badge b-pass'>%s</span>" % (e(ss.user["username"]), e(ss.user["role"].upper())), unsafe_allow_html=True)
    if st.button("Sign out"):
        store.audit(ss.user["username"], "logout"); ss.user = None; ss.pop("scan_idx", None); st.rerun()
    st.caption("Compliance-assistance prototype for selected controls. Not a certification of compliance.")
pg.run()
