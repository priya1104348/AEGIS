"""
scheduler.py
-------------
Scheduled / Watch Mode
Re-runs the full scan pipeline on a configurable interval.
On each run, compares with the previous scan and fires alerts
ONLY for NEW vulnerabilities — not ones already known.

Usage:
  python scheduler.py http://target.com --interval 30    # every 30 min
  python scheduler.py http://target.com --watch          # every 5 min (dev mode)
  python scheduler.py http://target.com --count 3        # run exactly 3 times then stop
"""

import sys
import os
import time
import json
import signal
import argparse
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PROJECT_ROOT)

from crawler.crawler          import run_crawler
from scanner.scanner_engine   import ScannerEngine
from forensic.logger          import ForensicLogger
from ai_module.ai_engine      import run_ai_analysis
from alerts.alert_system      import AlertSystem
from scanner.comparison       import ScanComparator
from reports.generator        import run_reports

SCHEDULE_LOG = os.path.join(PROJECT_ROOT, "database", "schedule_log.json")
PREV_SCAN    = os.path.join(PROJECT_ROOT, "database", "previous_scan.json")


class PenTestScheduler:
    """
    Runs the platform in a continuous loop.
    Each iteration:
      1. Crawl + scan the target
      2. Compare with previous scan
      3. Alert ONLY on NEW findings (avoids alert fatigue)
      4. Save results and sleep until next interval
    """

    def __init__(self, target: str, interval_min: int = 60,
                 max_runs: int = None, send_email: bool = False):
        self.target       = target
        self.interval_sec = interval_min * 60
        self.max_runs     = max_runs
        self.send_email   = send_email
        self.run_count    = 0
        self.running      = True
        self.history      = self._load_history()

        # Catch Ctrl+C gracefully
        signal.signal(signal.SIGINT,  self._handle_stop)
        signal.signal(signal.SIGTERM, self._handle_stop)

        os.makedirs(os.path.dirname(SCHEDULE_LOG), exist_ok=True)

    def _handle_stop(self, sig, frame):
        print(f"\n\n[Scheduler] Signal received — stopping after current run...")
        self.running = False

    def _load_history(self) -> list:
        if os.path.exists(SCHEDULE_LOG):
            with open(SCHEDULE_LOG) as f:
                return json.load(f)
        return []

    def _save_history(self, entry: dict):
        self.history.append(entry)
        with open(SCHEDULE_LOG, "w") as f:
            json.dump(self.history[-100:], f, indent=2, default=str)   # Keep last 100

    def _load_prev_scan(self) -> list:
        if os.path.exists(PREV_SCAN):
            with open(PREV_SCAN) as f:
                return json.load(f)
        return []

    def _save_curr_scan(self, results: list):
        with open(PREV_SCAN, "w") as f:
            json.dump(results, f, default=str)

    def _fingerprint(self, finding: dict) -> str:
        return f"{finding.get('type')}::{finding.get('endpoint')}::{finding.get('payload','')}"

    def _run_single_scan(self) -> dict:
        """Execute one full scan cycle. Returns a summary dict."""
        ts    = datetime.now().isoformat()
        print(f"\n{'═'*60}")
        print(f"  [Scheduler] Run #{self.run_count + 1}  —  {ts[:19]}")
        print(f"  Target: {self.target}")
        print(f"{'═'*60}")

        # Crawl
        print("\n  [1/4] Crawling...")
        crawl = run_crawler(self.target, max_pages=20)
        print(f"       {len(crawl['urls'])} URLs, {len(crawl['forms'])} forms")

        # Scan
        print("\n  [2/4] Scanning...")
        engine = ScannerEngine()
        engine.load_plugins()
        scan_results = engine.run_all(self.target, crawl)
        confirmed    = [r for r in scan_results if r.get("success")]
        print(f"       {len(scan_results)} tests, {len(confirmed)} vulnerabilities")

        # AI
        print("\n  [3/4] AI analysis...")
        ai       = run_ai_analysis(self.target, scan_results)
        prio     = ai["prioritized"]
        summary  = ai["summary"]
        risk_cnt = ai["risk_counts"]

        # Compare with previous scan → only alert on NEW findings
        print("\n  [4/4] Comparing with previous scan...")
        prev    = self._load_prev_scan()
        new_findings = []

        if prev:
            prev_fps = {self._fingerprint(r) for r in prev if r.get("success")}
            new_findings = [
                f for f in prio
                if self._fingerprint(f) not in prev_fps
            ]
            print(f"       Previous: {sum(1 for r in prev if r.get('success'))} vulns  "
                  f"Current: {len(prio)} vulns  "
                  f"NEW: {len(new_findings)}")
        else:
            new_findings = prio
            print(f"       First run — {len(prio)} findings treated as new")

        # Alert ONLY on new critical findings
        alert_targets = [f for f in new_findings
                         if f.get("risk_level") in ("Critical", "High")]
        if alert_targets:
            alert_sys = AlertSystem()
            alert_sys.check_and_alert(alert_targets, self.target, self.send_email)
        else:
            print("       No new critical findings — no alert")

        # Log
        logger = ForensicLogger()
        logger.log_all(scan_results)

        # Reports (only if there are new findings worth reporting)
        report_paths = {}
        if new_findings:
            report_paths = run_reports(
                self.target, prio, summary, risk_cnt,
                len(scan_results), logger.get_all(), export_pdf=False
            )

        # Save scan as new baseline
        self._save_curr_scan(scan_results)

        # Build run summary
        run_summary = {
            "run":          self.run_count + 1,
            "timestamp":    ts,
            "target":       self.target,
            "total_tests":  len(scan_results),
            "total_vulns":  len(prio),
            "new_findings": len(new_findings),
            "risk_counts":  risk_cnt,
            "alerted":      len(alert_targets),
            "reports":      list(report_paths.keys()),
        }
        self._save_history(run_summary)
        return run_summary

    def _print_run_summary(self, s: dict):
        print(f"\n  ── Run #{s['run']} Summary ──────────────────────────")
        print(f"  Total tests   : {s['total_tests']}")
        print(f"  Vulnerabilities: {s['total_vulns']}")
        print(f"  NEW this run  : {s['new_findings']}")
        rc = s['risk_counts']
        print(f"  Critical: {rc.get('Critical',0)}  "
              f"High: {rc.get('High',0)}  "
              f"Medium: {rc.get('Medium',0)}")
        print(f"  Alerts sent   : {s['alerted']}")

    def run(self):
        """Main scheduler loop."""
        interval_min = self.interval_sec // 60
        print(f"\n{'═'*60}")
        print(f"  SCHEDULED PENTEST — {self.target}")
        print(f"  Interval : every {interval_min} minute(s)")
        print(f"  Max runs : {self.max_runs or '∞'}")
        print(f"  Press Ctrl+C to stop cleanly")
        print(f"{'═'*60}")

        while self.running:
            # Check max runs
            if self.max_runs and self.run_count >= self.max_runs:
                print(f"\n[Scheduler] Reached max runs ({self.max_runs}). Stopping.")
                break

            # Execute one scan
            try:
                summary = self._run_single_scan()
                self.run_count += 1
                self._print_run_summary(summary)
            except Exception as e:
                print(f"\n[Scheduler] ERROR during run #{self.run_count+1}: {e}")
                import traceback; traceback.print_exc()

            # Wait unless this was the last run
            if self.max_runs and self.run_count >= self.max_runs:
                break
            if not self.running:
                break

            # Sleep with countdown display
            next_run = datetime.now().strftime("%H:%M:%S")
            print(f"\n  [Scheduler] Next scan in {interval_min} min "
                  f"(Ctrl+C to stop)...")

            for remaining in range(self.interval_sec, 0, -1):
                if not self.running:
                    break
                mins, secs = divmod(remaining, 60)
                sys.stdout.write(
                    f"\r  Waiting: {mins:02d}:{secs:02d} remaining...  "
                )
                sys.stdout.flush()
                time.sleep(1)
            sys.stdout.write("\r" + " " * 50 + "\r")

        self._print_final_stats()

    def _print_final_stats(self):
        """Print overall statistics across all runs."""
        print(f"\n{'═'*60}")
        print(f"  SCHEDULER STOPPED — Final Statistics")
        print(f"{'═'*60}")
        print(f"  Target      : {self.target}")
        print(f"  Total runs  : {self.run_count}")
        if self.history:
            total_tests = sum(h.get("total_tests", 0) for h in self.history[-self.run_count:])
            total_alerts = sum(h.get("alerted", 0) for h in self.history[-self.run_count:])
            total_new   = sum(h.get("new_findings", 0) for h in self.history[-self.run_count:])
            print(f"  Total tests : {total_tests}")
            print(f"  New findings: {total_new}")
            print(f"  Alerts fired: {total_alerts}")
        print(f"  Log file    : {SCHEDULE_LOG}")
        print(f"{'═'*60}\n")


# ── DEMO / DRY-RUN (prints what would happen without sleeping) ─
class DryRunScheduler(PenTestScheduler):
    """
    Runs 2 iterations immediately (no sleep) for testing.
    Second run uses a slightly modified scan to simulate change detection.
    """
    def __init__(self, target: str):
        super().__init__(target, interval_min=0, max_runs=2)
        self.interval_sec = 0

    def run(self):
        print(f"\n[DryRun] Running {self.max_runs} iterations without sleep...\n")
        for i in range(self.max_runs):
            if not self.running:
                break
            summary = self._run_single_scan()
            self.run_count += 1
            self._print_run_summary(summary)
        self._print_final_stats()


# ─────────────────────────────────────────────
# CLI entry point
# ─────────────────────────────────────────────
if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Scheduled Penetration Test Runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Re-scan every 60 minutes
  python scheduler.py http://target.com --interval 60

  # Re-scan every 5 minutes (watch / dev mode)
  python scheduler.py http://target.com --watch

  # Run exactly 3 times then stop
  python scheduler.py http://target.com --count 3

  # Dry-run: 2 immediate scans (no sleep) for testing
  python scheduler.py http://target.com --dry-run
        """
    )
    parser.add_argument("target",          nargs="?", help="Target URL")
    parser.add_argument("--interval",      type=int, default=60,
                        help="Minutes between scans (default: 60)")
    parser.add_argument("--watch",         action="store_true",
                        help="Watch mode: scan every 5 minutes")
    parser.add_argument("--count",         type=int, default=None,
                        help="Stop after N scans")
    parser.add_argument("--dry-run",       action="store_true",
                        help="Run 2 immediate scans for testing (no sleep)")
    parser.add_argument("--email",         action="store_true",
                        help="Send email alerts for new critical findings")
    args = parser.parse_args()

    target = args.target or input("Target URL: ").strip()
    if not target.startswith(("http://", "https://")):
        target = "http://" + target

    if args.dry_run:
        DryRunScheduler(target).run()
    else:
        interval = 5 if args.watch else args.interval
        PenTestScheduler(
            target,
            interval_min = interval,
            max_runs     = args.count,
            send_email   = args.email,
        ).run()
