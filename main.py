"""Run the IDS (rule engine + ML model) on a pcap or live interface and log alerts.

  python main.py --pcap-in logs/pcaps/x.pcap                 # offline replay
  sudo .venv/bin/python main.py --iface vboxnet0             # live
  ... --detector rule|ml|both   (default both; ml uses actual_ml/models)
  ... --record-metrics   also write logs/tuning_metrics.csv (one row per source
                         per non-overlapping window) for `alerts/logger.py tune`

In --detector both, the ML detector also checks the rule engine's live per-source
window: a borderline ML call its own multiclass step would otherwise drop is kept
(and named) when the rule engine independently matches an attack for that source
right now. See ml_detector.py's module docstring.
"""
from __future__ import annotations

import argparse

from alerts.logger import ALERT_LOG, AlertLogger, MetricsRecorder, resolve_attacks
from capture.sniffer import read_pcap, start_capture
from config import DEFAULT_CONFIG
from rules import RuleBasedDetector


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Rule-based network IDS (passive)")
    p.add_argument("--pcap-in")
    p.add_argument("--iface")
    p.add_argument("--bpf", help="BPF capture filter for --iface, e.g. 'not port 5000' "
                   "to ignore the dashboard's own traffic")
    p.add_argument("--window", type=float, default=DEFAULT_CONFIG.window_seconds)
    p.add_argument("--record-metrics", action="store_true")
    p.add_argument("--alerts-path", help="alert CSV to append to (default logs/alerts.csv)")
    p.add_argument("--detector", choices=("rule", "ml", "both"), default="both")
    p.add_argument("--ml-threshold", type=float,
                   help="fix the attack probability needed for an ML alert; if omitted, the "
                   "value applied in the dashboard is used (default 0.5)")
    p.add_argument("--ml-unclassified", action="store_true",
                   help="also log ML alerts that match no known attack type (ml_anomaly)")
    a = p.parse_args(argv)
    if bool(a.pcap_in) == bool(a.iface):
        p.error("give exactly one of --pcap-in or --iface")

    det = RuleBasedDetector(a.window)
    use_rules = a.detector in ("rule", "both")

    def corroborate(source_ip):
        """Current rule-engine window match for this source, or None.

        Lets the ML detector keep a borderline call its own multiclass model
        would otherwise drop, when the rule engine's independent live window
        for the same source matches an attack pattern right now. Runs even in
        --detector ml mode, since the window is cheap to keep and only its
        logging (not its upkeep) is gated by use_rules.
        """
        stats = det.tracker.get_stats(source_ip)
        hits = resolve_attacks(stats, det.thresholds)
        return hits[0] if hits else None

    ml = None
    if a.detector in ("ml", "both"):
        from ml_detector import DEFAULT_PROB_THRESHOLD, MLDetector, threshold_file
        fixed = a.ml_threshold is not None
        ml = MLDetector(prob_threshold=a.ml_threshold if fixed else DEFAULT_PROB_THRESHOLD,
                        threshold_path=None if fixed else threshold_file(a.alerts_path or ALERT_LOG),
                        report_unclassified=a.ml_unclassified, corroborate=corroborate)
        print(f"ML threshold: {ml.prob_threshold} "
              f"({'fixed by --ml-threshold' if fixed else 'changeable from the dashboard'})")
    log = AlertLogger(*([a.alerts_path] if a.alerts_path else []), cooldown_sec=0)  # the detector already applies its cooldown
    rec_m = MetricsRecorder() if a.record_metrics else None
    next_cut = [None]

    def log_ml(alerts):
        for al in alerts:   # probability is not a counter/threshold pair, so it is not logged as one
            log.log_alert(al["source_ip"], al["attack_type"], "ml", now=al["timestamp"])

    def handle(rec):
        # Always run the rule engine so its window is current for `corroborate`,
        # even in --detector ml mode; only its own alerts are gated by use_rules.
        rule_alerts = det.process_record(rec)
        if ml:
            log_ml(ml.process_record(rec))
        if not use_rules:
            return
        for al in rule_alerts:
            log.log_alert(al["source_ip"], al["attack_type"], "rule",
                          al["observed_value"], al["threshold"], a.window,
                          now=al["timestamp"])
        if rec_m:
            if next_cut[0] is None:
                next_cut[0] = rec.timestamp + a.window
            elif rec.timestamp >= next_cut[0]:
                for ip, st in det.tracker.snapshot().items():
                    rec_m.record(ip, st, window_sec=a.window, now=rec.timestamp)
                next_cut[0] = rec.timestamp + a.window

    try:
        if a.pcap_in:
            for rec in read_pcap(a.pcap_in):
                handle(rec)
        else:
            start_capture(handle, iface=a.iface, bpf_filter=a.bpf)
    except KeyboardInterrupt:
        pass
    finally:
        if ml:
            log_ml(ml.flush())
        log.close()
        if rec_m:
            rec_m.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
