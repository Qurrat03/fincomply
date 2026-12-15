<div align="center">

# 🛡️ FinComply

### Compliance-as-Code for FinTech Applications

**Detect → Map → Assess → Enforce → Evidence**

!\[Python](https://img.shields.io/badge/Python-3.11%2B-1B7F4C?logo=python\&logoColor=white)
!\[Docker](https://img.shields.io/badge/Docker-required-1B7F4C?logo=docker\&logoColor=white)
!\[GitHub Actions](https://img.shields.io/badge/CI-GitHub%20Actions-1B7F4C?logo=githubactions\&logoColor=white)
!\[Status](https://img.shields.io/badge/status-academic%20prototype-B7791F)
[!\[FinComply compliance check](https://github.com/Qurrat03/fincomply/actions/workflows/fincomply.yml/badge.svg)](https://github.com/YOUR-USERNAME/YOUR-REPO/actions/workflows/fincomply.yml)

*An automated security assessment and compliance-readiness prototype that checks fintech application code against selected State Bank of Pakistan (SBP) Technology Risk Management and PCI DSS control areas, blocks risky releases, and keeps audit evidence.*

<!-- SCREENSHOT 1 (banner): put your exhibition photo or the Overview "Release blocked" screenshot here -->

!\[FinComply overview](docs/screenshots/01-overview-blocked.png)

</div>

> \*\*Please read:\*\* FinComply is an \*\*academic prototype\*\* built for the FinTech Expo Fall 2026. It automates \*selected technical checks\*. It \*\*does not certify\*\* SBP, PCI DSS or any other compliance, and it does not replace a formal security audit. The demo applications in this repository are \*\*intentionally vulnerable\*\* and are used only for demonstration.

\---

## Table of contents

1. [What is FinComply?](#what-is-fincomply)
2. [The problem](#the-problem)
3. [Key features](#key-features)
4. [How it works](#how-it-works)
5. [Screenshots](#screenshots)
6. [Controls and regulatory mapping](#controls-and-regulatory-mapping)
7. [SBP TRM Section 6 coverage](#sbp-trm-section-6-coverage)
8. [Quick start](#quick-start)
9. [Using the dashboard](#using-the-dashboard)
10. [Custom policy rules, roles and audit log](#custom-policy-rules-roles-and-audit-log)
11. [CI/CD with GitHub Actions](#cicd-with-github-actions)
12. [Demo applications (inputs)](#demo-applications-inputs)
13. [Project structure](#project-structure)
14. [Testing](#testing)
15. [Limitations and responsible use](#limitations-and-responsible-use)
16. [Future work](#future-work)
17. [References](#references)
18. [Author](#author)

\---

## What is FinComply?

FinComply is a **compliance-as-code** tool. It reads a software project (source code, dependency files, Dockerfiles and configuration), runs several security scanners and custom checks, links every finding to a selected control area in the **SBP Technology Risk Management (TRM) Framework** and **PCI DSS v4.0.1**, decides whether a release should be **approved, warned or blocked**, and saves **audit evidence** for every run.

A developer sees the exact **file, line and function**, why it matters and how to fix it. A compliance or audit person sees the control status, risk, coverage and history in a dashboard.

**Input:** the project folder (repository) of the application being checked, plus the rules in `controls/`.
**Output:** a pass / warn / block decision, JSON + HTML + SARIF evidence reports, and the dashboard.
FinComply never reads customer data or transactions. It checks *how the software is built*.

## The problem

* Pakistan's digital payments are growing fast: SBP reports **14.3 billion retail payments in FY2025–26, 92% of them digital**.
* SBP's **Technology Risk Management Framework for Payment Institutions** (PSP\&OD Circular No. 04 of 2025) set a compliance deadline of **31 March 2026**, with penal action for non-compliance.
* Many small teams still check this manually, late and with weak evidence. Established compliance platforms are commercial subscriptions built mainly around international frameworks, so local SBP requirements usually have to be mapped by hand.

FinComply is a small, focused attempt to automate the **technical evidence layer**: continuous checks in the pipeline, SBP-aware mapping, code-level findings and audit-ready records.

## Key features

|Feature|What it gives you|
|-|-|
|**Multi-tool scanning**|Gitleaks (secrets), Trivy (vulnerable dependencies), Bandit (Python code) and custom checks for Docker, configuration and logging|
|**14 built-in controls**|Secrets, dependencies, container, transport security, logging, authentication, database exposure, default credentials, unsafe code, weak crypto, debug mode, sensitive data in logs|
|**Regulatory mapping**|Each control is linked to SBP TRM Section 6 paragraphs and PCI DSS requirement areas, with the **limit of the check** stated|
|**Code-level evidence**|File, line, enclosing function (Python AST), numbered code snippet, secret values redacted, before/after fix|
|**Risk-based enforcement**|Critical/High failures block the build, Medium warns, Low is recorded|
|**Custom policy rules**|An admin adds organization-specific checks from the dashboard, no code needed|
|**Roles and audit log**|Admin, auditor and viewer roles; every sign-in, policy change and scan is logged|
|**Coverage map**|All **49** SBP TRM Section 6 paragraphs marked Automated / Partial / Planned / Manual|
|**Remediation tracker**|First detected, open, resolved and verified, derived from scan history|
|**Financial exposure view**|A scenario-based estimate (*not* real loss) that links technical risk to finance|
|**Audit evidence**|JSON, HTML and **SARIF** reports saved for every scan|
|**CI/CD gate**|GitHub Actions runs on every push and pull request and fails the build when a Critical/High control fails|
|**Offline mode**|Uses the cached Trivy database when there is no internet|

## How it works

```mermaid
flowchart LR
    A\[Developer pushes code] --> B\[GitHub Actions]
    B --> C\["Detect: Gitleaks, Trivy, Bandit, custom checks"]
    C --> D\["Map: SBP TRM and PCI DSS control areas"]
    D --> E\["Assess: risk level and illustrative exposure"]
    E --> F{Enforce}
    F -->|Critical or High control failed| G\[Build blocked]
    F -->|Required controls passed| H\[Build approved]
    G --> I\["Evidence: JSON, HTML, SARIF and dashboard"]
    H --> I
```

|Step|What happens|
|-|-|
|**1. Detect**|Scanners and custom checks find violations in code, dependencies, containers and configuration|
|**2. Map**|Findings are normalized and linked to the control in `controls/controls.yaml`|
|**3. Assess**|A transparent rule table sets the risk level (no machine learning); an illustrative financial exposure is calculated|
|**4. Enforce**|The pipeline passes, warns or blocks the release|
|**5. Evidence**|A dated report is saved and compared with the previous scan|

**Risk rules**

|Failed control severity|Pipeline action|
|-|-|
|Critical|Block the build|
|High|Block the build|
|Medium|Warn and require review|
|Low|Record for monitoring|

**Illustrative financial exposure** (a scenario, never a prediction of real loss):

```
Affected transactions  N\_a = N\_d × (H / 24)
Illustrative exposure  X   = N\_a × L
```

where `N\_d` is transactions per day, `H` is assumed downtime in hours and `L` is an assumed loss per transaction.

## Screenshots

> Add your screenshots to `docs/screenshots/` with exactly these file names.

### 1\. Release gate (Overview)

Shows "Release blocked / approved", summary cards, controls grouped by category and scan history.

!\[Overview](docs/screenshots/01-overview-blocked.png)

### 2\. Code-level findings

Exact file, line and function, the highlighted code line, and a before/after fix.

!\[Findings](docs/screenshots/02-findings-code-evidence.png)

### 3\. Custom policy rules

An administrator adds a rule without code and tests it before saving.

!\[Policy rules](docs/screenshots/03-policy-rules.png)

### 4\. SBP TRM Section 6 coverage

An honest view of what software can and cannot evidence.

!\[Coverage](docs/screenshots/04-coverage.png)

### 5\. Remediation tracker

Findings move from open to resolved when a later scan confirms the fix.

!\[Remediation](docs/screenshots/05-remediation.png)

### 6\. CI/CD gate on GitHub

The insecure version fails (red) and the fixed version passes (green).

!\[GitHub Actions](docs/screenshots/06-github-actions.png)

### 7\. Exhibition

FinComply presented at the FinTech Expo, UIT University.

!\[Exhibition](docs/screenshots/07-exhibition.jpg)

## Controls and regulatory mapping

SBP references are paragraph numbers of **Section 6 (Technology and Cyber Risk Management)** of the annex to PSP\&OD Circular No. 04 of 2025. PCI DSS is shown at requirement level as *potentially relevant where applicable*, because PCI DSS applies according to a system's scope.

> The mappings show the control \*\*area\*\* each check supports. They do not mean that SBP or PCI DSS requires these specific tools, and a PASS does not mean full compliance.

|ID|Control|Severity|Tool|SBP TRM area|PCI DSS area|
|-|-|-|-|-|-|
|SEC-01|No hardcoded secrets in code|Critical|Gitleaks + built-in pattern check|6.H(b)(i)|Req. 6 and 8 (supporting)|
|DEP-01|No known critical vulnerable dependencies|High|Trivy|6.D(a)–(b), 6.F(a)–(b)|Req. 6|
|CON-01|Container does not run as root|High|Custom Dockerfile check|6.B(c) (indirect)|Req. 2 and 7|
|CON-02|Base image is pinned, not `latest`|Medium|Custom Dockerfile check|No direct clause; supporting practice|Req. 2|
|CRY-01|No insecure transport settings|High|Custom configuration check|6.H(c)|Req. 4|
|LOG-01|Payment-event logging is configured|High|Custom code check|6.J(a), 6.H(e)|Req. 10|
|AUTH-01|Payment endpoints require authentication|High|Custom code check|6.B(b), 6.B(c) (supporting)|Req. 7 and 8|
|DB-01|Database not publicly exposed|High|Custom configuration check|6.E(b), 6.C(i)|Req. 1 and 2|
|ACC-01|No default or weak passwords in configuration|High|Custom configuration check|6.B(b)|Req. 2 and 8|
|PY-01|No unsafe dynamic code execution (`eval`/`exec`)|High|Bandit|No direct clause; supports 6.E(b)|Req. 6|
|PY-02|No shell commands built from input|High|Bandit|No direct clause; supports 6.E(b)|Req. 6|
|PY-03|No weak cryptographic hash or cipher|Medium|Bandit|6.H(c) (indirect)|Req. 3 and 4|
|CFG-01|Debug mode is disabled|Medium|Custom check|No direct clause; supports 6.E(b)|Req. 2 and 6|
|LOG-02|No sensitive data written to logs|High|Custom code check|6.J(a), 6.E(b) (supporting)|Req. 3 and 10|

Every control also records its **root cause, fix advice, business impact and the limit of the automated check** (see `controls/controls.yaml`).

## SBP TRM Section 6 coverage

FinComply does not claim to cover the whole framework. The coverage map (`controls/coverage.yaml`) classifies each of the **49 paragraphs** of Section 6:

|Assessment|Paragraphs|Meaning|
|-|-|-|
|**Automated**|1|A direct automated check exists|
|**Partial**|13|A check gives supporting evidence only|
|**Planned**|3|Could be automated later, not built yet|
|**Manual**|32|Needs policy, process or organizational evidence|

**14 of 49** paragraphs have at least some automated technical evidence. This is a **coverage view, not a compliance percentage**: most of the framework is governance and operational evidence that code scanning cannot see.

## Quick start

### Requirements

* Python 3.11 or newer
* Docker Desktop (running) for Gitleaks and Trivy
* Git

### Install and run

```bash
git clone https://github.com/YOUR-USERNAME/YOUR-REPO.git
cd YOUR-REPO
python -m venv .venv
.venv\\Scripts\\activate          # Windows PowerShell: .\\.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt  # includes Bandit
```

The first scan downloads the scanner images and the Trivy vulnerability database (internet needed, a few minutes).

### Scan a project

```bash
python -m fincomply scan demo-app
```

Useful options:

|Option|Purpose|
|-|-|
|`--offline`|Use the cached Trivy database (no download)|
|`--no-fail`|Never return a failing exit code (the pipeline will not block)|
|`--daily-tx 10000 --downtime-hours 2 --loss-per-tx 500`|Inputs for the illustrative exposure|
|`--custom-rules path.yaml`|Use another custom rules file|

Pre-cache the Trivy database while online (for exhibitions or offline use):

```bash
docker run --rm -v fincomply-trivy-cache:/root/.cache/ aquasec/trivy:latest image --download-db-only
```

### Start the dashboard

```bash
python -m streamlit run dashboard/app.py
```

Open `http://localhost:8501`. The first run asks you to **create the administrator account** (there are no default passwords).

## Using the dashboard

|Section|Page|Who|What it shows|
|-|-|-|-|
|Monitor|**Overview**|All|Release gate, summary cards, controls by category, severity chart, scan history|
|Monitor|**Findings**|All|Failed controls with file, line, function, code snippet, before/after fix|
|Monitor|**Coverage**|All|All 49 SBP Section 6 paragraphs with assessment type|
|Monitor|**Remediation**|All|Open / resolved findings, verified by later scans|
|Govern|**Policy Rules**|All view, admin edits|Built-in controls and custom rules; admin adds, enables, disables, deletes|
|Govern|**Scan Control**|Admin|Run a scan, choose the project, load the insecure or fixed demo app|
|Govern|**Users**|Admin|Create and disable users, assign roles|
|Govern|**Audit Log**|Admin, auditor|Who did what and when|
|Reports|**Control Mapping**|All|SBP / PCI / policy mapping and limits|
|Reports|**Financial Risk**|All|Scenario-based exposure and business risk of failed controls|
|Reports|**Audit Evidence**|All|Scan history and JSON, HTML and SARIF downloads|

## Custom policy rules, roles and audit log

Different organizations have different rules. An **administrator** can add checks from **Policy Rules** without changing code.

**Rule types**

|Type|Example|
|-|-|
|Text or pattern must **not** appear|No `print(` in `\*.py` files|
|Text or pattern **must** appear|Every service file contains a required notice|
|A file **must exist**|`SECURITY.md` is present|
|A package must **not** be used|A banned library in `requirements\*.txt`|

Each rule has a title, policy source, reference, severity, fix advice and a **Test rule** button that runs it on a folder before saving. Rules are saved in `controls/custom\_rules.yaml`: **commit this file** so GitHub Actions applies the same policy as the dashboard.

**Roles**

|Role|Can do|
|-|-|
|**admin**|Policy rules, scans, users, audit log|
|**auditor**|Read-only dashboard plus the audit log|
|**viewer**|Read-only dashboard|

**Security notes (prototype level):** passwords are stored as salted PBKDF2 hashes in a local SQLite file (`fincomply.db`, not committed); rules use only four safe types (no arbitrary code); patterns are length-checked and screened for slow regular expressions; the last active admin cannot be disabled. A production deployment would use the organization's single sign-on.

## CI/CD with GitHub Actions

The workflow `.github/workflows/fincomply.yml` runs on every **push to `main`**, every **pull request**, and on demand.

* If a Critical or High control fails, the job **fails** and the check turns red.
* Reports are uploaded as an artifact; SARIF is uploaded to code scanning on a best-effort basis.
* **Run it on another folder:** *Actions → FinComply compliance check → Run workflow → Folder to scan* (for example `samples/wallet-service-insecure`).

**Make it a real gate.** A red check only *blocks* a merge when it is required. In GitHub: *Settings → Branches (or Rules → Rulesets) → add a rule for `main` → Require a pull request before merging → Require status checks to pass → select the FinComply check.*

<!-- SCREENSHOT 6: GitHub Actions list showing red and green runs goes in docs/screenshots/06-github-actions.png (see Screenshots above) -->

## Demo applications (inputs)

FinComply scans any project folder. The repository includes deliberately vulnerable demo inputs, each with an insecure and a fixed version:

|Input|Folder|Notes|
|-|-|-|
|Payment API (main demo)|`demo-app/` (switch with `scripts/switch.py`), sources in `demo-variants/`|Hardcoded key, old libraries, root container, http endpoint, no logging, no authentication, exposed database, weak password, `eval`, shell, weak hash, debug mode, sensitive data printed|
|Wallet and loan service (second input)|`samples/wallet-service-insecure/` and `samples/wallet-service-fixed/`|A different application checked by the same rules|

```bash
python scripts/switch.py bad     # insecure payment API
python scripts/switch.py good    # fixed payment API
python -m fincomply scan samples/wallet-service-insecure
python -m fincomply scan samples/wallet-service-fixed
```

> ⚠️ These applications contain fake secrets and old, vulnerable dependency versions \*\*on purpose\*\*. GitHub may show dependency alerts for them. Never deploy them.

**In a real company**, FinComply would be pointed at the team's own repository. Demo apps are used here because real bank code is confidential.

### Three-minute demo

1. Sign in as admin → **Scan Control** → load the insecure demo app → run a scan → **Overview** shows "Release blocked".
2. **Findings** → show the exact line, function and fix.
3. **Policy Rules** → add a custom rule live → rescan → the new control appears.
4. Load the fixed app → rescan → "Release approved". Show **Remediation** and **Audit Evidence**.
5. Show the **GitHub Actions** page (red and green runs), then sign in as a viewer to show the role limits.

A full command sheet is in [`DEMO\_COMMANDS.md`](DEMO_COMMANDS.md).

## Project structure

```
fincomply/
├── fincomply/                 # engine
│   ├── cli.py                 # command: python -m fincomply scan <folder>
│   ├── scanners.py            # Gitleaks, Trivy, Bandit and built-in secret patterns
│   ├── checks.py              # custom code and configuration checks
│   ├── engine.py              # control evaluation and PASS / WARN / BLOCK decision
│   ├── evidence.py            # file, line, function (AST) and code snippets
│   ├── custom\_rules.py        # admin-defined policy rules
│   ├── store.py               # SQLite users, roles and audit log
│   ├── report.py              # JSON, HTML and SARIF evidence reports
│   ├── lifecycle.py           # finding lifecycle from scan history
│   ├── coverage.py            # SBP Section 6 coverage summary
│   └── exposure.py            # illustrative financial exposure model
├── controls/
│   ├── controls.yaml          # 14 built-in controls and mappings
│   ├── coverage.yaml          # all 49 SBP Section 6 paragraphs
│   └── custom\_rules.yaml      # rules added from the dashboard
├── dashboard/app.py           # Streamlit dashboard
├── demo-app/                  # active demo project (insecure or fixed)
├── demo-variants/             # vulnerable and fixed payment API
├── samples/                   # second input: wallet and loan service
├── scripts/switch.py          # switch the demo app
├── tests/                     # unit tests
├── reports/                   # generated evidence (not committed)
├── docs/screenshots/          # README screenshots
└── .github/workflows/fincomply.yml
```

## Testing

```bash
python -m unittest tests.test\_fincomply -v
```

The tests cover the custom checks, evidence and redaction, parsers, decision rules, custom rules, user store and audit log, coverage and lifecycle logic, and the Trivy offline fallback.

## Limitations and responsible use

* A **PASS** means the selected automated checks passed. It does **not** mean the application is compliant with SBP, PCI DSS or any law.
* Most of SBP TRM Section 6 is governance, process and operational evidence that code cannot verify (see the coverage map).
* Scanners can miss problems; FinComply does not replace penetration testing, manual review or independent audit.
* Several mappings are *supporting* relationships, and some controls have no direct clause (stated in the table).
* Pattern-based checks can produce false positives or false negatives.
* The financial exposure is a **scenario estimate**, not a prediction of real loss.
* Access control and the local SQLite database are prototype-level.
* PCI DSS applies according to scope; confirm applicability for your own system.

## Future work

* More controls from SBP Section 6, for example token expiry, session timeout and end-of-life software checks.
* Infrastructure-as-code scanning (for example Checkov) and support for more languages.
* An **evidence workflow** for manual requirements: owners, due dates, document upload and reviewer approval.
* Assign findings to people and track overdue remediation.
* Pull-request comments and PDF audit reports.
* Single sign-on and a server database for team use.
* Optional AI-assisted explanations of findings, with deterministic rules always deciding pass or fail.
* Additional frameworks, only after their applicability and clauses are verified.

## References

* SBP, *Technology Risk Management Framework for Payment Institutions*, PSP\&OD Circular No. 04 of 2025: [https://www.sbp.org.pk/circulars/pspod-circular-no-04-of-2025](https://www.sbp.org.pk/circulars/pspod-circular-no-04-of-2025)
* SBP, framework annex (PDF): [https://www.sbp.org.pk/psd/2025/C4-annex.pdf](https://www.sbp.org.pk/psd/2025/C4-annex.pdf)
* SBP, *Annual Payment Systems Review FY2025–26*: [https://www.sbp.org.pk/assets/document/publications/Annual-Payment-Systems-Review-FY26.pdf](https://www.sbp.org.pk/assets/document/publications/Annual-Payment-Systems-Review-FY26.pdf)
* PCI Security Standards Council, document library (PCI DSS v4.0.1): [https://www.pcisecuritystandards.org/document\_library/](https://www.pcisecuritystandards.org/document_library/)
* Open Policy Agent, using OPA in CI/CD pipelines: [https://www.openpolicyagent.org/docs/cicd](https://www.openpolicyagent.org/docs/cicd)
* Tools: [Gitleaks](https://github.com/gitleaks/gitleaks), [Trivy](https://trivy.dev/), [Bandit](https://github.com/PyCQA/bandit), [Streamlit](https://streamlit.io/)
* A. Zakharchenko, "Integrating continuous compliance into DevSecOps pipelines: A data engineering perspective," *Software*, vol. 5, no. 1, Art. 6, 2026. [https://doi.org/10.3390/software5010006](https://doi.org/10.3390/software5010006)
* F. Moyón et al., "Aligning security compliance and DevOps: A longitudinal study," arXiv:2512.14453, 2025. [https://arxiv.org/abs/2512.14453](https://arxiv.org/abs/2512.14453)

## Author

**Qurratulain**
BS Software Engineering, UIT University, Karachi, Pakistan
Project for the **FinTech Expo Fall 2026** (Finance and Accounting course)

🔗 LinkedIn: [https://www.linkedin.com/in/YOUR-PROFILE](https://www.linkedin.com/in/YOUR-PROFILE)

*Feedback from fintech, security and compliance professionals is very welcome. Please open an issue or message me.*

