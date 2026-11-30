# 🔐 AI-Powered Automated Penetration Testing & Forensic Analysis Platform

A complete, modular, Python-based penetration testing platform that crawls web applications, detects vulnerabilities using a plugin system, performs forensic logging, generates reports (HTML + PDF), and alerts on critical findings.

---

## Table of Contents

- [Features](#features)
- [Project Structure](#project-structure)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Modules](#modules)
- [Scanner Plugins](#scanner-plugins)
- [Configuration](#configuration)
- [Scheduled / Watch Mode](#scheduled--watch-mode)
- [REST API & Dashboard](#rest-api--dashboard)
- [Running Tests](#running-tests)
- [Extending the Platform](#extending-the-platform)
- [Ethical Use](#ethical-use)

---

## Features

| Feature | Details |
|---|---|
| **Web Crawler** | BFS crawl, extracts all URLs, forms, input fields |
| **6 Scanner Plugins** | SQLi, XSS, CSRF, Open Redirect, Directory Traversal, Sensitive Files |
| **Plugin Architecture** | Drop a `.py` file in `scanner/plugins/` — auto-loaded |
| **Exploitation Engine** | Re-verifies each finding, saves a PoC `.txt` file |
| **Forensic Logger** | Every HTTP test logged with timestamp, payload, response |
| **Forensic Analysis** | Timeline replay, pattern analysis, evidence export |
| **AI Module** | CVSS-based risk scoring, executive summary, vuln explainer |
| **Alert System** | Console + file alerts; SMTP email on Critical findings |
| **3 HTML Reports** | Executive (mgmt), Technical (devs), Forensic (audit) |
| **PDF Export** | All 3 reports rendered to PDF via WeasyPrint |
| **Scan Comparison** | Before/after diff, improvement %, new/fixed findings |
| **Stealth Mode** | Random delays, rotating User-Agents, proxy support |
| **Auth Support** | Form login, HTTP Basic, Bearer token, Cookie injection |
| **SQLite Database** | Full relational DB with scans/findings/events/alerts tables |
| **Config System** | `config.yaml` + env var overrides (`PENTEST_*`) |
| **Scheduler** | Re-scan on timer, alert only on NEW findings |
| **Flask Dashboard** | `/scan` `/report` `/forensics` `/api/stats` |
| **Rich CLI** | ANSI colours, live progress bars, full `--help` |
| **Test Suite** | 69 pytest tests, all passing |

---

## Project Structure

```
project/
├── cli.py                        # Rich CLI entry point (recommended)
├── main.py                       # Simple pipeline entry point
├── scheduler.py                  # Scheduled / watch mode
├── config.py                     # Config system (YAML + env vars)
├── config.yaml                   # Auto-generated settings file
├── requirements.txt
│
├── crawler/
│   └── crawler.py                # BFS web crawler
│
├── scanner/
│   ├── scanner_engine.py         # Dynamic plugin loader
│   ├── stealth.py                # Rate limiting + UA rotation
│   ├── auth.py                   # Auth session (form/basic/bearer/cookie)
│   ├── comparison.py             # Scan diff / improvement tracking
│   └── plugins/
│       ├── sqli_plugin.py        # SQL Injection
│       ├── xss_plugin.py         # Cross-Site Scripting
│       ├── csrf_plugin.py        # CSRF token detection
│       ├── open_redirect_plugin.py
│       ├── directory_traversal_plugin.py
│       └── sensitive_files_plugin.py
│
├── exploitation/
│   └── exploit_engine.py         # Confirms vulns, saves PoC files
│
├── forensic/
│   ├── logger.py                 # Forensic event logger (JSON)
│   └── forensic_analysis.py     # Timeline, patterns, evidence export
│
├── ai_module/
│   └── ai_engine.py             # Risk scoring, summary, AI assistant
│
├── alerts/
│   └── alert_system.py          # Console + email alerts
│
├── reports/
│   ├── generator.py             # Jinja2 HTML + WeasyPrint PDF
│   └── templates/
│       ├── executive_report.html
│       ├── technical_report.html
│       └── forensic_report.html
│
├── database/
│   ├── db.py                    # SQLite layer (scans/findings/events/alerts)
│   └── logs.json                # JSON fallback log
│
├── dashboard/
│   └── app.py                   # Flask dashboard + REST API
│
└── tests/
    └── test_platform.py         # 69 pytest unit tests
```

---

## Quick Start

```bash
# 1. Clone / download the project
cd project/

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run a scan (interactive prompt if no URL given)
python cli.py http://target.com

# 4. Or use main.py for a simpler run
python main.py http://target.com
```

> ⚠️ **Only scan systems you own or have explicit written permission to test.**

---

## Usage

### Basic scan

```bash
python cli.py http://target.com
```

### Stealth mode (slow, rotating headers)

```bash
python cli.py http://target.com --stealth --delay 2 5
```

### Run specific plugins only

```bash
python cli.py http://target.com --plugins sqli xss csrf
```

### Scan behind a login wall

```bash
# Form-based login (auto-detects fields)
python cli.py http://target.com --auth-user admin --auth-pass secret

# Bearer token
python cli.py http://target.com --auth-bearer eyJhbGc...

# Inject cookies from browser
python cli.py http://target.com --auth-cookie session=abc123 csrf_token=xyz
```

### Save to SQLite + skip PDF

```bash
python cli.py http://target.com --db --no-pdf
```

### Compare with previous scan

```bash
python cli.py http://target.com --compare
```

### Launch dashboard after scan

```bash
python cli.py http://target.com --dashboard
```

### All options

```
python cli.py --help
```

---

## Modules

### Crawler (`crawler/crawler.py`)

```python
from crawler.crawler import run_crawler

result = run_crawler("http://target.com", max_pages=20)
# result = {"target": "...", "urls": [...], "forms": [...]}
```

### Scanner Engine (`scanner/scanner_engine.py`)

```python
from scanner.scanner_engine import ScannerEngine

engine = ScannerEngine()
engine.load_plugins()         # auto-loads all plugins/
results = engine.run_all(target, crawl_data)
# results = [{"type":"SQLi", "endpoint":"...", "success":True, ...}, ...]
```

### AI Analysis (`ai_module/ai_engine.py`)

```python
from ai_module.ai_engine import run_ai_analysis, AIAssistant

ai = run_ai_analysis(target, scan_results)
print(ai["summary"])          # executive summary text
print(ai["prioritized"])      # findings sorted by CVSS score

# Get explanation + fix for any vuln type
print(AIAssistant().explain("SQLi"))
```

### Forensic Logger (`forensic/logger.py`)

```python
from forensic.logger import ForensicLogger

logger = ForensicLogger()
logger.log_all(scan_results)
logger.get_vulnerabilities()  # only confirmed findings
```

### Report Generator (`reports/generator.py`)

```python
from reports.generator import run_reports

paths = run_reports(target, vulnerabilities, summary,
                    risk_counts, total_tests, log_entries,
                    export_pdf=True)
# paths = {"executive": {"html":"...", "pdf":"..."}, ...}
```

### Database (`database/db.py`)

```python
import database.db as db

db.init_db()
scan_id = db.create_scan("http://target.com")
db.insert_findings_bulk(scan_id, findings)
db.finish_scan(scan_id, total_tests=25, vuln_count=3, ...)

stats = db.dashboard_stats()
db.export_to_json("/tmp/export.json")
```

### Stealth Session (`scanner/stealth.py`)

```python
from scanner.stealth import StealthConfig, StealthSession

cfg  = StealthConfig(enabled=True, min_delay=1.0, max_delay=3.0, proxy="http://127.0.0.1:8080")
sess = StealthSession(cfg)
resp = sess.get("http://target.com/page")
sess.print_stats()
```

### Auth (`scanner/auth.py`)

```python
from scanner.auth import AuthSession

auth = AuthSession()
auth.auto_form_login("http://target.com", "admin", "password")
# auth.bearer_token("eyJhbG...")
# auth.inject_cookies({"session": "abc"}, domain="target.com")

# Now use auth.get() / auth.post() instead of requests.get/post
resp = auth.get("http://target.com/dashboard")
```

---

## Scanner Plugins

Each plugin is a Python file in `scanner/plugins/` that exposes:

```python
PLUGIN_NAME = "MyPlugin"

def run_test(target: str, crawl_data: dict) -> list:
    # Returns list of result dicts:
    # {"type":"MyPlugin","endpoint":"...","payload":"...","success":bool,"evidence":"..."}
    ...
```

Drop any new `.py` file in `scanner/plugins/` and it is auto-loaded next run.

### Built-in plugins

| Plugin | Severity | What it tests |
|---|---|---|
| `sqli_plugin.py` | Critical | SQL error strings in response after injection |
| `xss_plugin.py` | High | Payload reflection in HTML response body |
| `csrf_plugin.py` | Medium | POST forms without CSRF tokens |
| `open_redirect_plugin.py` | Medium | Redirect params pointing to `evil.com` |
| `directory_traversal_plugin.py` | High | `../` sequences leaking `/etc/passwd` |
| `sensitive_files_plugin.py` | High | `.env`, `.git/config`, backups, admin panels |

---

## Configuration

Edit `config.yaml` (auto-generated on first run):

```yaml
scanner:
  max_pages: 20
  timeout: 10
  plugins: all            # or list: [sqli, xss, csrf]

stealth:
  enabled: false
  min_delay: 0.1
  max_delay: 0.5

smtp:
  host: smtp.gmail.com
  port: 587
  user: your@gmail.com
  password: app_password  # use Gmail App Password
  to: security@company.com

alerts:
  send_email: false       # set true to enable email

reports:
  export_pdf: true

database:
  backend: sqlite         # "json" or "sqlite"
```

Override any setting with environment variables:

```bash
export PENTEST_STEALTH_ENABLED=true
export PENTEST_SCANNER_MAX_PAGES=50
export PENTEST_SMTP_HOST=smtp.company.com
python cli.py http://target.com
```

---

## Scheduled / Watch Mode

```bash
# Re-scan every 60 minutes (default)
python scheduler.py http://target.com --interval 60

# Watch mode: every 5 minutes
python scheduler.py http://target.com --watch

# Run exactly 3 times then stop
python scheduler.py http://target.com --count 3

# Dry run: 2 immediate scans for testing
python scheduler.py http://target.com --dry-run
```

The scheduler only alerts on **new** findings — it won't spam you about issues you already know about.

---

## REST API & Dashboard

```bash
# Start the dashboard
python cli.py http://target.com --dashboard
# Or standalone:
python dashboard/app.py
```

| Route | Method | Description |
|---|---|---|
| `/` | GET | Overview: stats, recent alerts |
| `/scan` | GET/POST | Run a new scan from the browser |
| `/report` | GET | View and download HTML/PDF reports |
| `/forensics` | GET | Attack timeline and pattern analysis |
| `/api/stats` | GET | JSON stats endpoint |
| `/download_pdf/<file>` | GET | Download a specific PDF report |
| `/generate_reports` | GET | Regenerate all reports from DB |

---

## Running Tests

```bash
cd project/

# Run all 69 tests
pytest tests/test_platform.py -v

# Run only a specific module's tests
pytest tests/test_platform.py -v -k "crawler"
pytest tests/test_platform.py -v -k "database"
pytest tests/test_platform.py -v -k "ai"

# With coverage report
pytest tests/test_platform.py --cov=. --cov-report=term-missing
```

**Current results: 69 passed, 0 failed.**

---

## Extending the Platform

### Add a new scanner plugin

Create `scanner/plugins/my_plugin.py`:

```python
PLUGIN_NAME        = "MyVuln"
PLUGIN_DESCRIPTION = "My Custom Vulnerability Check"

def run_test(target: str, crawl_data: dict) -> list:
    results = []
    for form in crawl_data.get("forms", []):
        # ... your detection logic ...
        results.append({
            "type":        PLUGIN_NAME,
            "endpoint":    form["action"],
            "method":      form["method"],
            "payload":     "my_payload",
            "field":       ["field_name"],
            "success":     True,   # or False
            "evidence":    "What was found in the response",
            "status_code": 200,
        })
    return results
```

That's it — the scanner engine picks it up automatically.

### Add a new severity type to the AI module

In `ai_module/ai_engine.py`, add to `SEVERITY_SCORES` and `VULN_KNOWLEDGE`.

---

## Ethical Use

This platform is intended **exclusively** for:
- Security testing of systems **you own**
- Authorised penetration testing engagements (written permission required)
- Educational and research purposes in controlled lab environments

**Never** use this against systems without explicit written authorisation. Unauthorised scanning is illegal in most jurisdictions.
