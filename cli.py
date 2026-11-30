"""
cli.py
-------
Rich Command-Line Interface
Wraps main.py with:
  - Colored terminal output (no extra dependencies — pure ANSI)
  - Live progress bar
  - Full --help with all flags documented
  - --stealth mode flag
  - --auth flags for scanning behind login walls
  - --db flag to use SQLite instead of JSON
  - --no-pdf flag to skip PDF generation

Usage examples:
  python cli.py http://target.com
  python cli.py http://target.com --stealth --delay 1.0 2.0
  python cli.py http://target.com --auth-user admin --auth-pass secret
  python cli.py http://target.com --auth-bearer eyJhbG...
  python cli.py http://target.com --no-pdf --db
  python cli.py http://target.com --plugins sqli xss
  python cli.py http://target.com --compare          # compare with last scan
"""

import sys
import os
import argparse
import time

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)


# ── ANSI COLOUR HELPERS ───────────────────────────────────────
class C:
    """ANSI colour codes — auto-disabled if output is not a terminal."""
    _ON = sys.stdout.isatty()

    RED     = "\033[91m"  if _ON else ""
    YELLOW  = "\033[93m"  if _ON else ""
    GREEN   = "\033[92m"  if _ON else ""
    CYAN    = "\033[96m"  if _ON else ""
    BLUE    = "\033[94m"  if _ON else ""
    MAGENTA = "\033[95m"  if _ON else ""
    BOLD    = "\033[1m"   if _ON else ""
    DIM     = "\033[2m"   if _ON else ""
    RESET   = "\033[0m"   if _ON else ""

    @staticmethod
    def critical(s): return f"{C.BOLD}{C.RED}{s}{C.RESET}"
    @staticmethod
    def high(s):     return f"{C.BOLD}{C.YELLOW}{s}{C.RESET}"
    @staticmethod
    def medium(s):   return f"{C.YELLOW}{s}{C.RESET}"
    @staticmethod
    def ok(s):       return f"{C.GREEN}{s}{C.RESET}"
    @staticmethod
    def info(s):     return f"{C.CYAN}{s}{C.RESET}"
    @staticmethod
    def dim(s):      return f"{C.DIM}{s}{C.RESET}"
    @staticmethod
    def bold(s):     return f"{C.BOLD}{s}{C.RESET}"
    @staticmethod
    def header(s):   return f"{C.BOLD}{C.BLUE}{s}{C.RESET}"
    @staticmethod
    def severity(level: str, text: str) -> str:
        fn = {
            "Critical": C.critical,
            "High":     C.high,
            "Medium":   C.medium,
        }.get(level, C.ok)
        return fn(text)


# ── PROGRESS BAR ─────────────────────────────────────────────
class ProgressBar:
    """Simple inline progress bar drawn using ANSI/ASCII."""
    def __init__(self, total: int, width: int = 40, label: str = ""):
        self.total   = total
        self.width   = width
        self.label   = label
        self.current = 0

    def update(self, n: int = 1, label: str = None):
        self.current = min(self.current + n, self.total)
        if label:
            self.label = label
        self._draw()

    def _draw(self):
        pct    = self.current / self.total if self.total else 1
        filled = int(self.width * pct)
        bar    = "█" * filled + "░" * (self.width - filled)
        pct_s  = f"{pct*100:5.1f}%"
        label  = (self.label[:40] + "...") if len(self.label) > 40 else self.label
        line   = f"\r  {C.CYAN}[{bar}]{C.RESET} {pct_s}  {C.DIM}{label:<45}{C.RESET}"
        sys.stdout.write(line)
        sys.stdout.flush()
        if self.current >= self.total:
            sys.stdout.write("\n")
            sys.stdout.flush()

    def done(self):
        self.current = self.total
        self._draw()


# ── BANNER ────────────────────────────────────────────────────
def print_banner():
    lines = [
        "",
        C.bold("  ╔══════════════════════════════════════════════════════════╗"),
        C.bold("  ║") + C.header("  🔐  AI-Powered Penetration Testing Platform  v1.0      ") + C.bold("║"),
        C.bold("  ║") + C.dim("     Automated Web Vulnerability Scanner + Forensics        ") + C.bold("║"),
        C.bold("  ╚══════════════════════════════════════════════════════════╝"),
        "",
    ]
    for line in lines:
        print(line)


def print_phase(num: int, name: str):
    print(f"\n  {C.bold(f'[{num}]')} {C.info(name)}")
    print(f"  {'─'*56}")


def print_finding(f: dict, idx: int):
    sev   = f.get("risk_level", f.get("severity", "Info"))
    vtype = f.get("type", "?")
    ep    = f.get("endpoint", "")
    pay   = str(f.get("payload", ""))[:55]
    score = f.get("risk_score", "")
    score_str = f"  CVSS {score}" if score else ""
    print(f"  {C.dim(f'{idx:02d}.')} {C.severity(sev, f'[{sev}]'):30s} "
          f"{C.bold(vtype):10s} {C.dim(ep)}")
    print(f"       {C.dim('Payload:')} {pay}")
    if score_str:
        print(f"       {C.dim('Score :')}{score_str}")


def print_summary(results: dict):
    rc  = results.get("risk_counts", {})
    crit  = rc.get("Critical", 0)
    high  = rc.get("High", 0)
    med   = rc.get("Medium", 0)
    total = len(results.get("scan_results", []))
    vulns = len(results.get("vulnerabilities", []))

    print(f"\n  {'═'*58}")
    print(f"  {C.bold('SCAN COMPLETE')}")
    print(f"  {'═'*58}")
    print(f"  Target        : {C.info(results.get('target',''))}")
    print(f"  Tests run     : {C.bold(str(total))}")
    print(f"  Vulnerabilities: {C.bold(str(vulns))}")
    print(f"    {C.critical(f'Critical : {crit}')}")
    print(f"    {C.high(f'High     : {high}')}")
    print(f"    {C.medium(f'Medium   : {med}')}")

    reports = results.get("reports", {})
    if reports:
        print(f"\n  Reports generated:")
        for name, paths in reports.items():
            if isinstance(paths, dict):
                html = paths.get("html","")
                pdf  = paths.get("pdf","")
                print(f"    {C.dim(name+':')}")
                if html: print(f"      HTML → {C.dim(html)}")
                if pdf:  print(f"      PDF  → {C.info(pdf)}")
            else:
                print(f"    {C.dim(name+':')} {paths}")
    print(f"  {'═'*58}\n")


# ── ARGUMENT PARSER ───────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog        = "python cli.py",
        description = "AI-Powered Automated Penetration Testing Platform",
        formatter_class = argparse.RawDescriptionHelpFormatter,
        epilog = f"""
{C.bold('Examples:')}
  Basic scan:
    python cli.py http://target.com

  Stealth mode with slow delays:
    python cli.py http://target.com --stealth --delay 2 5

  Scan with form-based login:
    python cli.py http://target.com --auth-user admin --auth-pass secret

  Bearer token auth:
    python cli.py http://target.com --auth-bearer eyJhbGc...

  Run only specific plugins:
    python cli.py http://target.com --plugins sqli xss

  HTML only (no PDF):
    python cli.py http://target.com --no-pdf

  Save results to SQLite:
    python cli.py http://target.com --db

  Full options:
    python cli.py http://target.com --stealth --delay 1 3 \\
      --auth-user admin --auth-pass secret --plugins sqli xss csrf \\
      --max-pages 50 --db --dashboard

{C.bold('Severity levels:')}  Critical (9-10) > High (7-8) > Medium (4-6) > Low (1-3)
        """,
    )

    # Target
    p.add_argument(
        "target", nargs="?",
        help="Target URL to scan (e.g. http://target.com)"
    )

    # Scope
    scope = p.add_argument_group("Scan scope")
    scope.add_argument(
        "--max-pages", type=int, default=20, metavar="N",
        help="Max pages to crawl (default: 20)"
    )
    scope.add_argument(
        "--plugins", nargs="+",
        metavar="PLUGIN",
        choices=["sqli","xss","csrf","open_redirect","dir_traversal","sensitive_files","all"],
        default=["all"],
        help="Plugins to run. Choices: sqli xss csrf open_redirect dir_traversal sensitive_files all"
    )

    # Stealth
    stealth = p.add_argument_group("Stealth mode")
    stealth.add_argument(
        "--stealth", action="store_true",
        help="Enable stealth mode (random delays + UA rotation)"
    )
    stealth.add_argument(
        "--delay", nargs=2, type=float, default=[0.1, 0.5],
        metavar=("MIN", "MAX"),
        help="Request delay range in seconds (default: 0.1 0.5)"
    )
    stealth.add_argument(
        "--proxy", metavar="URL",
        help="HTTP/S proxy URL (e.g. http://127.0.0.1:8080)"
    )

    # Authentication
    auth = p.add_argument_group("Authentication (scan behind login)")
    auth.add_argument("--auth-user",    metavar="USERNAME", help="Form login username")
    auth.add_argument("--auth-pass",    metavar="PASSWORD", help="Form login password")
    auth.add_argument("--auth-login-url", metavar="URL",    help="Login form URL (default: /login)")
    auth.add_argument("--auth-bearer",  metavar="TOKEN",    help="Bearer token (JWT/OAuth)")
    auth.add_argument(
        "--auth-cookie", nargs="+", metavar="name=value",
        help="Inject session cookies e.g. --auth-cookie session=abc123 token=xyz"
    )

    # Output
    output = p.add_argument_group("Output options")
    output.add_argument(
        "--no-pdf", action="store_true",
        help="Skip PDF report generation (HTML only)"
    )
    output.add_argument(
        "--db", action="store_true",
        help="Save results to SQLite database (pentest.db)"
    )
    output.add_argument(
        "--email", action="store_true",
        help="Send email alerts on critical findings (configure SMTP first)"
    )

    # Extras
    extras = p.add_argument_group("Extra features")
    extras.add_argument(
        "--compare", action="store_true",
        help="Compare with the previous scan and show improvement %"
    )
    extras.add_argument(
        "--dashboard", action="store_true",
        help="Launch the Flask dashboard after scanning"
    )
    extras.add_argument(
        "--verbose", "-v", action="store_true",
        help="Verbose output (show every test)"
    )

    return p


# ── MAIN CLI RUNNER ───────────────────────────────────────────
def run_cli():
    parser = build_parser()
    args   = parser.parse_args()

    # Get target
    target = args.target
    if not target:
        print(f"\n  {C.info('Enter target URL')} (e.g. http://localhost:5556): ", end="")
        target = input().strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target

    print_banner()
    print(f"  {C.bold('Target')} : {C.info(target)}")

    # ── STEALTH CONFIG ────────────────────────────────────────
    from scanner.stealth import StealthConfig, get_session
    stealth_cfg = StealthConfig(
        enabled    = args.stealth,
        min_delay  = args.delay[0],
        max_delay  = args.delay[1],
        proxy      = args.proxy,
        verbose    = args.verbose,
    )
    if args.stealth:
        print(f"  {C.medium('Stealth')} : ON  delay={args.delay[0]}-{args.delay[1]}s  "
              f"proxy={args.proxy or 'none'}")
    get_session(stealth_cfg)   # Initialise global stealth session

    # ── AUTHENTICATION ────────────────────────────────────────
    auth_session = None
    if args.auth_user or args.auth_bearer or args.auth_cookie:
        from scanner.auth import AuthSession
        auth_session = AuthSession()

        if args.auth_bearer:
            auth_session.bearer_token(args.auth_bearer)

        elif args.auth_cookie:
            from urllib.parse import urlparse
            domain = urlparse(target).netloc
            cookies = {}
            for pair in args.auth_cookie:
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    cookies[k] = v
            auth_session.inject_cookies(cookies, domain)

        elif args.auth_user:
            login_url = args.auth_login_url or "/login"
            auth_session.auto_form_login(
                base_url   = target,
                username   = args.auth_user,
                password   = args.auth_pass or "",
                login_path = login_url,
            )

    # ── PHASE 2: CRAWLER ─────────────────────────────────────
    print_phase(2, "Web Crawler")
    bar = ProgressBar(1, label="Crawling...")
    from crawler.crawler import WebCrawler
    crawler = WebCrawler(target, max_pages=args.max_pages)
    crawl   = crawler.crawl()
    bar.done()
    print(f"  {C.ok('✓')} {len(crawl['urls'])} URLs   {len(crawl['forms'])} forms")

    # ── PHASE 3: SCANNER ─────────────────────────────────────
    print_phase(3, "Vulnerability Scanner")
    from scanner.scanner_engine import ScannerEngine
    engine = ScannerEngine()
    engine.load_plugins()

    # Filter plugins if --plugins specified
    if "all" not in args.plugins:
        plugin_map = {
            "sqli":             "SQLi",
            "xss":              "XSS",
            "csrf":             "CSRF",
            "open_redirect":    "OpenRedirect",
            "dir_traversal":    "DirTraversal",
            "sensitive_files":  "SensitiveFiles",
        }
        wanted = {plugin_map[p] for p in args.plugins}
        engine.plugins = [p for p in engine.plugins
                          if getattr(p, "PLUGIN_NAME", "") in wanted]
        print(f"  Running {len(engine.plugins)} selected plugin(s): "
              f"{', '.join(args.plugins)}")

    bar      = ProgressBar(len(engine.plugins), label="Scanning...")
    results  = []
    for plugin in engine.plugins:
        name = getattr(plugin, "PLUGIN_NAME", "?")
        bar.update(1, f"Plugin: {name}")
        try:
            r = plugin.run_test(target, crawl)
            results.extend(r)
        except Exception as e:
            print(f"\n  {C.high(f'Plugin {name} error: {e}')}")
    bar.done()

    confirmed = [r for r in results if r.get("success")]
    print(f"  {C.ok('✓')} {len(results)} tests   "
          f"{C.critical(str(len(confirmed)) + ' vulnerabilities')}")

    # ── PHASE 4: EXPLOITATION ─────────────────────────────────
    print_phase(4, "Exploitation Engine")
    from exploitation.exploit_engine import run_exploitation
    bar = ProgressBar(max(len(confirmed),1), label="Confirming...")
    pocs = run_exploitation(results)
    bar.done()
    print(f"  {C.ok('✓')} {len(pocs)} confirmed with PoC")

    # ── PHASE 5-6: FORENSICS ─────────────────────────────────
    print_phase(5, "Forensic Logging")
    from forensic.logger import ForensicLogger
    from forensic.forensic_analysis import ForensicAnalyzer
    logger   = ForensicLogger()
    logger.clear()
    logger.log_all(results)
    analyzer = ForensicAnalyzer(logger)
    ev_paths = analyzer.export_evidence()
    print(f"  {C.ok('✓')} {len(results)} events logged")

    # ── PHASE 7: AI ───────────────────────────────────────────
    print_phase(7, "AI Risk Analysis")
    from ai_module.ai_engine import run_ai_analysis
    ai        = run_ai_analysis(target, results)
    prio      = ai["prioritized"]
    summary   = ai["summary"]
    risk_cnt  = ai["risk_counts"]
    print(f"  {C.ok('✓')} Risk assessment complete")
    if prio:
        print(f"\n  {C.bold('Top vulnerabilities:')}")
        for i, f in enumerate(prio[:5], 1):
            print_finding(f, i)

    # ── PHASE 8: ALERTS ───────────────────────────────────────
    print_phase(8, "Alert System")
    from alerts.alert_system import run_alerts
    triggered = run_alerts(prio, target=target, send_email=args.email)
    if triggered:
        print(f"  {C.critical(f'⚠  {len(triggered)} CRITICAL alert(s) triggered')}")
    else:
        print(f"  {C.ok('✓')} No critical alerts")

    # ── PHASE 9: REPORTS ─────────────────────────────────────
    print_phase(9, "Report Generation")
    from reports.generator import run_reports
    bar     = ProgressBar(3, label="Generating reports...")
    reps    = run_reports(target, prio, summary, risk_cnt,
                          len(results), logger.get_all(),
                          export_pdf=not args.no_pdf)
    bar.done()
    for name, paths in reps.items():
        if isinstance(paths, dict):
            pdf = paths.get("pdf")
            print(f"  {C.ok('✓')} {name:12s} HTML "
                  + (f"+ {C.info('PDF')} " if pdf else "") + "generated")

    # ── PHASE 10: COMPARISON ──────────────────────────────────
    if args.compare:
        print_phase(10, "Scan Comparison")
        import json
        prev_file = os.path.join(PROJECT_ROOT, "database", "previous_scan.json")
        if os.path.exists(prev_file):
            with open(prev_file) as f:
                prev = json.load(f)
            from scanner.comparison import ScanComparator
            comp = ScanComparator(prev, results, "Previous", "Current")
            cr   = comp.compare()
            pct  = cr["improvement_pct"]
            color_fn = C.ok if pct > 0 else (C.critical if pct < 0 else C.medium)
            print(f"  {color_fn(f'Improvement: {pct:+.1f}%')}")
            print(f"  Fixed: {C.ok(str(cr['fixed_count']))}  "
                  f"New: {C.critical(str(cr['new_count']))}  "
                  f"Unchanged: {cr['unchanged_count']}")
        else:
            print(f"  {C.dim('No previous scan to compare with.')}")

    # Save baseline for next run
    import json
    os.makedirs(os.path.join(PROJECT_ROOT, "database"), exist_ok=True)
    with open(os.path.join(PROJECT_ROOT, "database", "previous_scan.json"), "w") as f:
        json.dump(results, f, default=str)

    # ── SQLite DB SAVE ────────────────────────────────────────
    if args.db:
        print_phase(15, "Saving to SQLite Database")
        import database.db as db
        db.init_db()
        scan_id = db.create_scan(target)
        db.insert_findings_bulk(scan_id, prio)
        db.insert_events_bulk(scan_id, logger.get_all())
        db.finish_scan(scan_id, len(results), len(prio),
                       "Critical" if risk_cnt.get("Critical") else "High",
                       summary[:500])
        stats = db.dashboard_stats()
        print(f"  {C.ok('✓')} Saved to {db.DB_PATH}")
        print(f"       Total scans in DB : {stats['total_scans']}")
        print(f"       Total findings    : {stats['findings']['total']}")

    # ── FINAL SUMMARY ─────────────────────────────────────────
    print_summary({
        "target":        target,
        "scan_results":  results,
        "vulnerabilities": prio,
        "risk_counts":   risk_cnt,
        "reports":       reps,
    })

    # ── DASHBOARD ─────────────────────────────────────────────
    if args.dashboard:
        print(f"  {C.info('Launching dashboard at http://localhost:5001')}")
        from dashboard.app import app
        app.run(debug=False, port=5001)


if __name__ == "__main__":
    run_cli()
