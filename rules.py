"""Rule-based detector: port scan, SYN flood, ICMP flood.

Built on the capture layer: feed it PacketRecords; it reads the per-source
sliding-window counters from SourceWindowTracker and applies the thresholds
(alerts.logger.DEFAULT_THRESHOLDS, or logs/thresholds.json after tuning).
All timing uses PACKET time, so replaying a pcap gives identical alerts.

    det = RuleBasedDetector()
    for rec in read_pcap("logs/pcaps/x.pcap"):
        for alert in det.process_record(rec):
            ...   # shared alert format, see docs/interfaces.md

Detection only; nothing is blocked or sent.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from alerts.logger import compute_severity, load_thresholds, resolve_attacks, rule_value
from capture.flow_tracker import SourceWindowTracker
from capture.packet_record import PacketRecord
from config import DEFAULT_CONFIG


class RuleBasedDetector:
    def __init__(self, window_seconds: float = DEFAULT_CONFIG.window_seconds,
                 thresholds: Optional[Dict[str, float]] = None,
                 cooldown_seconds: float = 10.0,
                 thresholds_path: Optional[str] = None) -> None:
        self.window_seconds = float(window_seconds)
        self.cooldown_seconds = cooldown_seconds
        if thresholds is None:
            kw = {"expected_window_sec": self.window_seconds}
            thresholds = (load_thresholds(thresholds_path, **kw) if thresholds_path
                          else load_thresholds(**kw))
        self.thresholds = dict(thresholds)
        self.tracker = SourceWindowTracker(self.window_seconds)
        self._last_alert: Dict[Tuple[str, str], float] = {}

    def process_record(self, rec: PacketRecord) -> List[dict]:
        """Update the window with one packet; return new alerts (usually []).

        Every rule is evaluated independently on its own protocol-specific counter
        (see alerts.logger.RULE_COUNTER). A repeat alert for the same source and
        attack inside the cooldown is suppressed, so one burst is one alert row.
        Severity is rated at the moment the threshold is crossed (volume and speed).
        """
        self.tracker.update(rec)
        stats = self.tracker.get_stats(rec.src_ip)
        alerts = []
        for attack in resolve_attacks(stats, self.thresholds):
            observed = rule_value(stats, attack)
            sev, score = compute_severity(observed, self.thresholds[attack],
                                          self.window_seconds, stats["window_span"])
            key = (rec.src_ip, attack)
            last = self._last_alert.get(key)
            if last is not None and rec.timestamp - last < self.cooldown_seconds:
                continue
            self._last_alert[key] = rec.timestamp
            alerts.append({
                "timestamp": rec.timestamp,
                "source_ip": rec.src_ip,
                "attack_type": attack,
                "detector": "rule",
                "observed_value": observed,
                "threshold": self.thresholds[attack],
                "window_sec": self.window_seconds,
                "severity": sev,
                "severity_score": round(score, 2),
            })
        if len(self._last_alert) > 10000:   # drop long-expired entries (bounded memory)
            self._last_alert = {k: v for k, v in self._last_alert.items()
                                if rec.timestamp - v < self.cooldown_seconds}
        return alerts

    def reset(self) -> None:
        self.tracker = SourceWindowTracker(self.window_seconds)
        self._last_alert.clear()
