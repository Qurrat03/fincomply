"""FinComply dashboard.  Run:  python -m streamlit run dashboard/app.py"""
import html, json, sys
from pathlib import Path
import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from fincomply import exposure, lifecycle, coverage as cov

DARK, GREEN, MID, LIGHT, PALE = "#01411C", "#1B7F4C", "#4C9A6A", "#DDEEE3", "#F3F8F4"
INK, MUTED, AMBER, RED, LINE = "#2D3436", "#5F6B66", "#B7791F", "#A63A32", "#C9DCCF"
e = html.escape

st.set_page_config(page_title="FinComply", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
html, body, [class*="css"] { font-family: 'Segoe UI', 'Helvetica Neue', Arial, sans-serif; color: #2D3436; }
.block-container { padding-top: 1.2rem; max-width: 1250px; }
[data-testid="stSidebar"] { background: #E6F0E9; }
.fc-hero { background: linear-gradient(120deg, #01411C 0%, #0B5A2E 60%, #1B7F4C 100%); color: #fff; border-radius: 14px; padding: 22px 28px; margin-bottom: 18px; }
.fc-hero h1 { color: #fff; margin: 0; font-size: 2rem; letter-spacing: .3px; }
.fc-hero p { color: #DDEEE3; margin: 4px 0 12px 0; font-size: .95rem; }
.fc-chip { display: inline-block; background: rgba(255,255,255,.14); border: 1px solid rgba(255,255,255,.35); color: #fff; border-radius: 20px; padding: 3px 14px; margin-right: 6px; font-size: .82rem; }
.fc-card { background: #fff; border: 1px solid #C9DCCF; border-top: 4px solid #1B7F4C; border-radius: 10px; padding: 14px 18px; height: 100%; }
.fc-card .lab { color: #5F6B66; font-size: .78rem; text-transform: uppercase; letter-spacing: .6px; }
.fc-card .val { font-size: 1.9rem; font-weight: 700; color: #01411C; line-height: 1.25; }
.fc-card .sub { color: #5F6B66; font-size: .82rem; }
.fc-card.warn { border-top-color: #B7791F; } .fc-card.bad { border-top-color: #A63A32; } .fc-card.bad .val { color: #A63A32; } .fc-card.warn .val { color: #B7791F; }
.badge { display: inline-block; padding: 2px 11px; border-radius: 12px; font-size: .78rem; font-weight: 600; color: #fff; }
.b-pass { background: #1B7F4C; } .b-fail { background: #A63A32; } .b-warn { background: #B7791F; } .b-ne { background: #8A9690; }
.sev-Critical { color: #A63A32; font-weight: 700; } .sev-High { color: #B7791F; font-weight: 700; } .sev-Medium { color: #5F6B66; font-weight: 600; } .sev-Low { color: #8A9690; }
table.fc { border-collapse: collapse; width: 100%; background: #fff; border: 1px solid #C9DCCF; border-radius: 8px; overflow: hidden; }
table.fc th { background: #01411C; color: #fff; text-align: left; padding: 9px 12px; font-size: .82rem; font-weight: 600; }
table.fc td { padding: 9px 12px; border-top: 1px solid #E3EEE6; font-size: .86rem; vertical-align: top; }
table.fc tr:nth-child(even) td { background: #F3F8F4; }
.code { background: #FBFDFB; border: 1px solid #C9DCCF; border-radius: 8px; margin: 6px 0 10px 0; overflow: hidden; }
.code .loc { background: #E6F0E9; color: #01411C; font-size: .8rem; font-weight: 600; padding: 5px 12px; }
.code pre, .code [data-testid="stMarkdownPre"] { margin: 0; padding: 8px 12px; font-family: Consolas, 'Courier New', monospace; font-size: .8rem; color: #2D3436; white-space: pre-wrap; background: transparent; }
.code pre span, .code [data-testid="stMarkdownPre"] span { display: block; min-height: 1.2em; white-space: pre-wrap; }
.code .hit { background: #F4DCD9; font-weight: 700; }
.code .ok { background: #DDEEE3; }
.fix2 { display: flex; gap: 10px; } .fix2 > div { flex: 1; }
.fc-note { background: #F3F8F4; border-left: 5px solid #1B7F4C; padding: 10px 14px; border-radius: 6px; color: #2D3436; font-size: .88rem; margin: 8px 0; }
.fc-detail { background: #fff; border: 1px solid #C9DCCF; border-radius: 10px; padding: 14px 18px; margin-bottom: 10px; }
.fc-detail h4 { margin: 0 0 6px 0; color: #01411C; } .fc-detail .k { color: #1B7F4C; font-weight: 700; }
button[data-baseweb="tab"] { font-weight: 600; } button[data-baseweb="tab"][aria-selected="true"] { color: #01411C; border-bottom: 3px solid #1B7F4C; }
</style>
""", unsafe_allow_html=True)

st.markdown("""<div class="fc-hero"><h1>🛡️ FinComply</h1><p>Compliance-as-Code for FinTech applications · aligned to selected SBP Technology Risk Management and PCI DSS control areas</p>
<span class="fc-chip">1 Detect</span><span class="fc-chip">2 Map</span><span class="fc-chip">3 Assess</span><span class="fc-chip">4 Enforce</span><span class="fc-chip">5 Evidence</span></div>""", unsafe_allow_html=True)

REPORTS = ROOT / "reports"
files = sorted(REPORTS.glob("report_*.json"), key=lambda p: p.stat().st_mtime)
if not files:
    st.info("No scans yet. Run:  python -m fincomply scan demo-app")
    st.stop()
reports = [json.loads(f.read_text(encoding="utf-8")) for f in files]
labels = ["%s | %s | %s" % (r["scan_time_utc"], r["summary"]["decision"], r["report_id"]) for r in reports]
choice = st.sidebar.selectbox("Scan report", range(len(reports)), index=len(reports) - 1, format_func=lambda i: labels[i])
rep = reports[choice]; summ = rep["summary"]
st.sidebar.markdown("**Repository:** %s  \n**Commit:** %s  \n**Target:** %s" % (rep["repository"], rep["commit"], rep["target"]))
st.sidebar.caption(rep["disclaimer"])

def badge(status):
    cls = {"PASS": "b-pass", "FAIL": "b-fail", "WARN": "b-warn", "BLOCK": "b-fail", "NOT_EVALUATED": "b-ne"}[status]
    return '<span class="badge %s">%s</span>' % (cls, status.replace("_", " "))
def card(label, value, sub="", kind=""):
    return '<div class="fc-card %s"><div class="lab">%s</div><div class="val">%s</div><div class="sub">%s</div></div>' % (kind, e(label), value, e(sub))

t1, t2, tc, tr, t3, t4, t5 = st.tabs(["Overview", "Findings", "Coverage", "Remediation", "Compliance Map", "Financial Risk", "Audit Evidence"])

with t1:
    d = summ["decision"]; kind = {"PASS": "", "WARN": "warn", "BLOCK": "bad"}[d]
    c = st.columns(4)
    c[0].markdown(card("Pipeline decision", {"PASS": "PASS", "WARN": "WARN", "BLOCK": "BLOCKED"}[d], summ["action"], kind), unsafe_allow_html=True)
    c[1].markdown(card("Compliance score", "%s%%" % summ["score_percent"], "of evaluated selected controls", kind), unsafe_allow_html=True)
    c[2].markdown(card("Passed / Failed", "%s / %s" % (summ["passed"], summ["failed"]), "selected controls", "bad" if summ["failed"] else ""), unsafe_allow_html=True)
    c[3].markdown(card("Not evaluated", str(summ["not_evaluated"]), "scanner unavailable" if summ["not_evaluated"] else "all scanners ran"), unsafe_allow_html=True)
    st.markdown("<br>", unsafe_allow_html=True)
    rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td class='sev-%s'>%s</td><td>%s</td><td>%s</td></tr>" % (e(r["id"]), e(r["title"]), r["severity"], r["severity"], e(r["tool"]), badge(r["status"])) for r in rep["controls"])
    st.markdown("<table class='fc'><tr><th>ID</th><th>Control</th><th>Severity</th><th>Checked by</th><th>Status</th></tr>%s</table>" % rows, unsafe_allow_html=True)
    st.subheader("Scan history")
    hist = pd.DataFrame([{"Scan": r["scan_time_utc"], "Failed controls": r["summary"]["failed"], "Decision": r["summary"]["decision"]} for r in reports])
    ch = alt.Chart(hist).mark_bar(size=34, cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(
        x=alt.X("Scan:N", sort=None, axis=alt.Axis(labelAngle=-20)), y=alt.Y("Failed controls:Q", axis=alt.Axis(tickMinStep=1)),
        color=alt.Color("Decision:N", scale=alt.Scale(domain=["PASS", "WARN", "BLOCK"], range=[GREEN, AMBER, RED])), tooltip=["Scan", "Failed controls", "Decision"]).properties(height=260)
    st.altair_chart(ch, width="stretch")

with t2:
    failed = [c for c in rep["controls"] if c["status"] == "FAIL"]
    if not failed:
        st.markdown('<div class="fc-note"><b>No failed controls</b> in this scan. All evaluated selected controls passed.</div>', unsafe_allow_html=True)
    for c in failed:
        st.markdown("""<div class="fc-detail"><h4>%s &nbsp; %s &nbsp; %s &nbsp; <span class="sev-%s">%s</span></h4>
<p><span class="k">Why it failed:</span> %s</p>
<p><span class="k">Potential PCI DSS relevance:</span> %s<br><span class="k">SBP TRM area:</span> %s</p></div>""" % (
            e(c["id"]), e(c["title"]), badge("FAIL"), c["severity"], c["severity"], e(c["root_cause"]), e(c["pci_dss"]), e(c["sbp_trm"])), unsafe_allow_html=True)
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
        st.markdown('<div class="fc-note"><b>Recommended fix:</b> %s<br><b>Limit of this automated check:</b> %s</div>' % (e(c["remediation"]), e(c["limit"])), unsafe_allow_html=True)
    ne = [c for c in rep["controls"] if c["status"] == "NOT_EVALUATED"]
    if ne:
        st.warning("Not evaluated: " + ", ".join(c["id"] for c in ne) + ". See scanner status in the Audit Evidence tab.")

with tc:
    st.subheader("SBP TRM Section 6: what software can and cannot evidence")
    items = cov.load(ROOT / "controls" / "coverage.yaml"); cs = cov.summarize(items)
    m = st.columns(5)
    m[0].markdown(card("Paragraphs assessed", str(cs["total"]), "SBP TRM Section 6"), unsafe_allow_html=True)
    m[1].markdown(card("Automated", str(cs["Automated"]), "check built, direct"), unsafe_allow_html=True)
    m[2].markdown(card("Partial", str(cs["Partial"]), "supporting evidence only"), unsafe_allow_html=True)
    m[3].markdown(card("Planned", str(cs["Planned"]), "can be automated later", "warn"), unsafe_allow_html=True)
    m[4].markdown(card("Manual", str(cs["Manual"]), "needs people and policy", "bad"), unsafe_allow_html=True)
    st.markdown('<div class="fc-note"><b>%s of %s paragraphs</b> have at least some automated technical evidence (Automated + Partial). This is a <b>coverage view, not a compliance percentage</b>: most of the framework is governance, process and operational evidence that code scanning cannot see.</div>' % (cs["Automated"] + cs["Partial"], cs["total"]), unsafe_allow_html=True)
    pick = st.multiselect("Show", ["Automated", "Partial", "Planned", "Manual"], default=["Automated", "Partial", "Planned", "Manual"])
    cls = {"Automated": "b-pass", "Partial": "b-warn", "Planned": "b-ne", "Manual": "b-fail"}
    rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td><span class='badge %s'>%s</span></td><td>%s</td><td>%s</td></tr>" % (e(i["id"]), e(i["requirement"]), cls[i["assessment"]], i["assessment"], e(", ".join(i["controls"]) or "-"), e(i["note"])) for i in items if i["assessment"] in pick)
    st.markdown("<table class='fc'><tr><th>SBP paragraph</th><th>Requirement (paraphrased)</th><th>Assessment</th><th>FinComply controls</th><th>Note</th></tr>%s</table>" % rows, unsafe_allow_html=True)

with tr:
    st.subheader("Remediation tracker (from scan history)")
    life = lifecycle.build(reports); ls = lifecycle.summary(life)
    m = st.columns(3)
    m[0].markdown(card("Findings tracked", str(ls["total"]), "across all scans"), unsafe_allow_html=True)
    m[1].markdown(card("Open", str(ls["open"]), "still present in latest scan", "bad" if ls["open"] else ""), unsafe_allow_html=True)
    m[2].markdown(card("Resolved", str(ls["resolved"]), "verified by a later scan"), unsafe_allow_html=True)
    st.markdown('<div class="fc-note">A finding is <b>Resolved</b> only when a later scan no longer reports it, which is the verification step. Assigning owners and due dates is planned future work.</div>', unsafe_allow_html=True)
    if life:
        scls = {"Open": "b-fail", "Reopened": "b-fail", "Resolved": "b-pass"}
        rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td>%s%s</td><td>%s</td><td class='sev-%s'>%s</td><td><span class='badge %s'>%s</span></td><td>%s</td></tr>" % (e(r["control"]), e(r["finding"][:90]), e(r["file"]), (":%s" % r["line"]) if r["line"] else "", r["first_detected"], r["severity"], r["severity"], scls[r["status"]], r["status"], e(r["resolved_in"] or "-")) for r in life)
        st.markdown("<table class='fc'><tr><th>Control</th><th>Finding</th><th>Location</th><th>First detected (UTC)</th><th>Severity</th><th>Status</th><th>Verified in scan</th></tr>%s</table>" % rows, unsafe_allow_html=True)

with t3:
    st.subheader("Control mapping (selected controls)")
    st.markdown('<div class="fc-note">Mappings show the control <b>area</b> each automated check supports. They do not mean SBP or PCI DSS requires these specific tools, and a PASS does not mean full compliance. SBP references are paragraph numbers of Section 6 of the TRM Framework annex (PSP&amp;OD Circular No. 04 of 2025).</div>', unsafe_allow_html=True)
    rows = "".join("<tr><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (e(c["id"]), e(c["title"]), e(c["tool"]), e(c["pci_dss"]), e(c["sbp_trm"]), e(c["limit"])) for c in rep["controls"])
    st.markdown("<table class='fc'><tr><th>ID</th><th>Control</th><th>Tool</th><th>Potential PCI DSS relevance</th><th>SBP TRM area</th><th>Limit of the check</th></tr>%s</table>" % rows, unsafe_allow_html=True)

with t4:
    st.subheader("Business impact and illustrative financial exposure")
    st.markdown('<div class="fc-note">Scenario-based estimate. <b>Actual financial loss is not measured.</b> Values are user-defined assumptions.</div>', unsafe_allow_html=True)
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
        st.subheader("Business risk of failed controls")
        rows = "".join("<tr><td><b>%s</b> %s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (e(c["id"]), e(c["title"]), c["impact"]["financial"], c["impact"]["operational"], c["impact"]["compliance"], c["impact"]["customer_trust"], "Immediate" if c["severity"] in ("Critical", "High") else "Planned") for c in failed)
        st.markdown("<table class='fc'><tr><th>Control</th><th>Financial</th><th>Operational</th><th>Compliance</th><th>Customer trust</th><th>Priority</th></tr>%s</table>" % rows, unsafe_allow_html=True)
    else:
        st.markdown('<div class="fc-note">No failed controls, so no business risk is flagged for this scan.</div>', unsafe_allow_html=True)

with t5:
    st.subheader("Audit evidence")
    st.markdown("**Report ID:** %s  \n**Commit:** %s  \n**Scan time (UTC):** %s" % (rep["report_id"], rep["commit"], rep["scan_time_utc"]))
    st.markdown("**Scanner status:** " + "; ".join("%s: %s" % (k, v) for k, v in rep["scanner_status"].items()))
    if "comparison_with_previous" in rep:
        k = rep["comparison_with_previous"]
        st.markdown('<div class="fc-note"><b>Compared with previous scan</b> (%s): failed controls %s → %s. Resolved: %s. New failures: %s.</div>' % (e(k["previous_report"]), k["previous_failed"], k["current_failed"], e(", ".join(k["resolved"]) or "none"), e(", ".join(k["new_failures"]) or "none")), unsafe_allow_html=True)
    rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s%%</td><td>%s</td></tr>" % (e(r["report_id"]), r["scan_time_utc"], e(r["commit"]), badge(r["summary"]["decision"]), r["summary"]["score_percent"], r["summary"]["failed"]) for r in reversed(reports))
    st.markdown("<table class='fc'><tr><th>Report ID</th><th>Time (UTC)</th><th>Commit</th><th>Decision</th><th>Score</th><th>Failed</th></tr>%s</table><br>" % rows, unsafe_allow_html=True)
    jf = files[choice]; hf = jf.with_suffix(".html")
    c1, c2 = st.columns(2)
    c1.download_button("Download JSON evidence", jf.read_bytes(), file_name=jf.name, mime="application/json")
    if hf.exists(): c2.download_button("Download HTML evidence report", hf.read_bytes(), file_name=hf.name, mime="text/html")
    sf = jf.with_suffix(".sarif")
    if sf.exists(): st.download_button("Download SARIF (for GitHub code scanning)", sf.read_bytes(), file_name=sf.name, mime="application/json")
