"""
main.py - AI-Powered Automated Penetration Testing Platform
Orchestrates all modules in sequence.
Usage: python main.py [target_url] [--dashboard]
"""
import sys, os, json, argparse
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)

from crawler.crawler             import run_crawler
from scanner.scanner_engine      import ScannerEngine
from exploitation.exploit_engine import run_exploitation
from forensic.logger             import ForensicLogger
from forensic.forensic_analysis  import ForensicAnalyzer
from ai_module.ai_engine         import run_ai_analysis, AIAssistant
from alerts.alert_system         import run_alerts
from reports.generator           import run_reports
from scanner.comparison          import ScanComparator

PREV_SCAN_FILE = os.path.join(PROJECT_ROOT, "database", "previous_scan.json")


def print_banner():
    print("\n" + "=" * 68)
    print("  🔐  AI-POWERED AUTOMATED PENETRATION TESTING PLATFORM")
    print("       + Forensic Analysis | v1.0")
    print("=" * 68)
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 68 + "\n")


def print_phase(num, name):
    print(f"\n{'─'*68}")
    print(f"  PHASE {num}: {name}")
    print(f"{'─'*68}")


def save_current_scan(results):
    os.makedirs(os.path.dirname(PREV_SCAN_FILE), exist_ok=True)
    with open(PREV_SCAN_FILE, "w") as f:
        json.dump(results, f, indent=2, default=str)


def load_previous_scan():
    if os.path.exists(PREV_SCAN_FILE):
        with open(PREV_SCAN_FILE) as f:
            return json.load(f)
    return []


def run_platform(target, launch_dashboard=False, send_email=False):
    print_banner()
    print(f"  Target URL: {target}")

    # PHASE 2: CRAWLER
    print_phase(2, "WEB CRAWLER")
    crawl_data = run_crawler(target, max_pages=10)
    print(f"\n  URLs: {len(crawl_data['urls'])} | Forms: {len(crawl_data['forms'])}")

    # PHASE 3: SCANNER
    print_phase(3, "PLUGIN-BASED VULNERABILITY SCANNER")
    engine = ScannerEngine()
    engine.load_plugins()
    scan_results = engine.run_all(target, crawl_data)
    confirmed_vulns = [r for r in scan_results if r.get("success")]
    print(f"\n  Tests: {len(scan_results)} | Vulnerabilities: {len(confirmed_vulns)}")

    # PHASE 4: EXPLOITATION
    print_phase(4, "EXPLOITATION ENGINE — CONFIRMING VULNERABILITIES")
    confirmed_pocs = run_exploitation(scan_results)
    print(f"\n  Confirmed with PoC: {len(confirmed_pocs)}")

    # PHASE 5: FORENSIC LOGGING
    print_phase(5, "FORENSIC LOGGING")
    logger = ForensicLogger()
    logger.clear()
    logger.log_all(scan_results)

    # PHASE 6: ADVANCED FORENSICS
    print_phase(6, "ADVANCED FORENSICS")
    analyzer = ForensicAnalyzer(logger)
    analyzer.print_analysis()
    evidence_paths = analyzer.export_evidence()

    # PHASE 7: AI ANALYSIS
    print_phase(7, "AI RISK ANALYSIS")
    ai_output   = run_ai_analysis(target, scan_results)
    prioritized = ai_output["prioritized"]
    summary     = ai_output["summary"]
    risk_counts = ai_output["risk_counts"]
    print("\n" + summary)
    if prioritized:
        print(AIAssistant().explain(prioritized[0]["type"]))

    # PHASE 8: ALERTS
    print_phase(8, "ALERT SYSTEM")
    triggered = run_alerts(prioritized, target=target, send_email=send_email)
    print(f"  Alerts triggered: {len(triggered)}")

    # PHASE 9: REPORTS (HTML + PDF)
    print_phase(9, "REPORT GENERATION  (HTML + PDF)")
    report_paths = run_reports(target, prioritized, summary, risk_counts,
                               len(scan_results), logger.get_all(), export_pdf=True)

    # PHASE 10: COMPARISON
    print_phase(10, "SCAN COMPARISON")
    previous = load_previous_scan()
    if previous:
        ScanComparator(previous, scan_results, "Previous Scan", "Current Scan").print_report()
    else:
        print("  No previous scan — this run saved as baseline.")
    save_current_scan(scan_results)

    # FINAL SUMMARY
    print("\n" + "=" * 68)
    print("  ✅  PENETRATION TEST COMPLETE — FINAL SUMMARY")
    print("=" * 68)
    print(f"  Target       : {target}")
    print(f"  Tests run    : {len(scan_results)}")
    print(f"  Vulns found  : {len(confirmed_vulns)}")
    print(f"    Critical   : {risk_counts.get('Critical',0)}")
    print(f"    High       : {risk_counts.get('High',0)}")
    print(f"    Medium     : {risk_counts.get('Medium',0)}")
    print(f"\n  Reports:")
    for name, paths in report_paths.items():
        print(f"    {name:12s} HTML → {paths['html']}")
        if paths.get('pdf'):
            print(f"    {name:12s} PDF  → {paths['pdf']}")
    print("=" * 68)

    if launch_dashboard:
        print_phase(11, "LAUNCHING DASHBOARD at http://localhost:5001")
        from dashboard.app import app as flask_app
        flask_app.run(debug=False, port=5001)

    return {"crawl": crawl_data, "scan_results": scan_results,
            "vulnerabilities": prioritized, "reports": report_paths}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AI-Powered PenTest Platform")
    parser.add_argument("target", nargs="?", default=None)
    parser.add_argument("--dashboard", action="store_true")
    parser.add_argument("--email", action="store_true")
    args = parser.parse_args()

    target = args.target or input("  Enter target URL: ").strip()
    if not target.startswith(("http://","https://")):
        target = "http://" + target
    run_platform(target, launch_dashboard=args.dashboard, send_email=args.email)
