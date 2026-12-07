# FinComply: Compliance-as-Code for FinTech Applications
Detect → Map → Assess → Enforce → Evidence. Compliance-assistance prototype for selected controls (not a certification of compliance).

## Setup
1. Install Python 3.11+, Docker Desktop (running) and Git.
2. `pip install -r requirements.txt` (includes Bandit)
3. First run downloads the scanner images and the Trivy vulnerability database (needs internet, a few minutes).

## Run
- Scan the demo app:  `python -m fincomply scan demo-app`
- Dashboard:  `python -m streamlit run dashboard/app.py`
- Switch the demo app:  `python scripts/switch.py good`  (fixed)  /  `python scripts/switch.py bad`  (vulnerable)
- Tests:  `python -m unittest tests.test_fincomply -v`
- Options:  `--daily-tx 10000 --downtime-hours 2 --loss-per-tx 500` (illustrative exposure inputs), `--no-fail` (never block)

## Exhibition demo (about 2 minutes)
1. `python scripts/switch.py bad`, commit and push: GitHub Action runs and FAILS (build blocked).
2. Show the Action summary and the dashboard (control, mapping, root cause, fix, business impact).
3. `python scripts/switch.py good`, commit and push: GitHub Action PASSES, new evidence report is created.
4. Dashboard: scan history shows failed controls going from 5 to 0.
Keep a recorded video and a local run as backup.

## Controls (14)
Main: SEC-01, DEP-01, CON-01, CON-02, CRY-01, LOG-01. Stretch: AUTH-01, DB-01, ACC-01. Added in v3: PY-01 (eval/exec), PY-02 (shell commands), PY-03 (weak hash/cipher), CFG-01 (debug mode), LOG-02 (sensitive data in logs).
Scanners: Gitleaks, Trivy (Docker), Bandit (pip) and custom checks.

## What each finding shows
File, line, enclosing function (Python AST), numbered code snippet (secret values redacted), why it failed, SBP/PCI area, before/after fix and the limit of the check.

## Extra views
- Coverage: all 49 paragraphs of SBP TRM Section 6 marked Automated / Partial / Planned / Manual (controls/coverage.yaml). This is a coverage view, not a compliance percentage.
- Remediation: finding lifecycle derived from scan history (first detected, open, resolved, verified in which scan).
- Each scan also writes a SARIF file (GitHub code scanning format).

## How it maps to the report
Controls and mappings: `controls/controls.yaml` (Table 5 of the Milestone 1 report). Risk rules: Critical/High fail = BLOCK, Medium = WARN, Low = recorded.
Exposure model: N_a = N_d x (H/24), X = N_a x L (scenario only, actual loss not measured).
