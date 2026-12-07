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
- Offline (no Wi-Fi): `python -m fincomply scan demo-app --offline` uses the cached Trivy database. Pre-cache it while online:  `docker run --rm -v fincomply-trivy-cache:/root/.cache/ aquasec/trivy:latest image --download-db-only`
- Options:  `--daily-tx 10000 --downtime-hours 2 --loss-per-tx 500` (illustrative exposure inputs), `--no-fail` (never block)

## v4: roles, custom policy rules, audit log
- First run of the dashboard asks you to create the administrator account (no default passwords). Users, roles and the audit log are stored in a local SQLite file (`fincomply.db`, not committed).
- Roles: **admin** (policy rules, scan control, users, audit log), **auditor** (read-only plus audit log), **viewer** (read-only).
- Admin can add custom rules from **Policy Rules** without code: forbidden text/pattern, required text, required file, banned package. Each rule has severity, policy source, reference and fix advice, and can be tested before saving.
- Rules are saved in `controls/custom_rules.yaml`. Commit it so GitHub Actions applies the same policy.
- Admin can run scans and load the insecure/fixed demo app from **Scan Control**.
- This is prototype-level access control; production would use the organization's single sign-on.

## Exhibition demo (about 3 minutes)
1. Sign in as admin, **Scan Control**: load the insecure demo app and run a scan. **Overview** shows "Release blocked".
2. **Findings**: show the exact line, function and fix. 
3. **Policy Rules**: add a custom rule live (for example no print( in *.py), run a scan, show the new control CUS-01 appear.
4. Load the fixed demo app, scan again: "Release approved". Show **Remediation** and **Audit Evidence**.
5. Sign in as a viewer: the policy and scan pages are not available. Show the **Audit Log** as admin.
Keep a recorded video and a local run as backup. For the pipeline demo push the insecure and then the fixed app to GitHub.
