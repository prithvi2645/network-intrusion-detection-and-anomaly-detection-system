"""ML detector: classifies finished flows with the trained NSL-KDD model (actual_ml/).

Pipeline: PacketRecord -> FlowTracker -> KddFeatureExtractor -> binary XGBoost
(attack / normal) -> multiclass Random Forest (DoS / Probe / R2L / U2R) to name it.

    det = MLDetector()
    for rec in read_pcap("x.pcap"):
        for alert in det.process_record(rec):
            ...                       # shared alert format, detector == "ml"
    for alert in det.flush():         # end of pcap: expire remaining flows
        ...

Alerts are raised when a flow finishes (RST, FIN/FIN, or 30 s idle), so ML alerts
lag the rule engine by up to the idle timeout. The alert timestamp is packet time.
Detection only; nothing is blocked or sent.

Optional fusion with the rule engine (wired by main.py via the `corroborate`
constructor argument): a flow the multiclass model calls "normal" but the binary
model isn't very sure about is normally dropped. If the rule engine's live
per-source window independently matches an attack pattern for that source right
now, the alert is kept instead of dropped, and named after the rule match. Each
detector still runs standalone if the other is disabled.
"""
from __future__ import annotations

import json
import os
from typing import Callable, Dict, List, Optional, Tuple

from alerts.logger import ml_severity
from capture.flow_tracker import Flow, FlowTracker
from capture.kdd_features import KddFeatureExtractor
from capture.packet_record import PacketRecord
from config import DEFAULT_CONFIG

MODEL_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "actual_ml", "models")
DEFAULT_PROB_THRESHOLD = 0.5
# Written by the dashboard's "Apply to detector" button, next to the alert log.
THRESHOLD_FILENAME = "ml_threshold.json"


def threshold_file(alerts_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(alerts_path)), THRESHOLD_FILENAME)


def valid_threshold(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 1


def load_threshold(path: str) -> float:
    """Saved decision threshold, or the default if the file is missing or invalid."""
    try:
        with open(path, encoding="utf-8") as fh:
            value = json.load(fh)["threshold"]
    except (OSError, ValueError, KeyError, TypeError):
        return DEFAULT_PROB_THRESHOLD
    return float(value) if valid_threshold(value) else DEFAULT_PROB_THRESHOLD


def save_threshold(path: str, value: float) -> None:
    if not valid_threshold(value):
        raise ValueError("threshold must be a number between 0 and 1")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"threshold": float(value)}, fh)
    os.replace(tmp, path)      # atomic: a running detector never reads a half-written file

# Dashboard attack type for a flagged flow. The multiclass label (DoS/Probe/R2L/U2R)
# does not map cleanly onto the rule engine's types (a SYN scan often looks like DoS to
# a model trained on NSL-KDD), so protocol and window features decide first:
#   ICMP -> icmp_flood;  TCP/UDP hitting many different services -> port_scan;
#   otherwise DoS -> syn_flood.  Anything else is reported as "ml_anomaly".
PORT_SCAN_DIFF_SRV = 0.5


def attack_type_for(label: str, row: dict) -> str:
    if row["protocol_type"] == "icmp":
        return "icmp_flood"
    if label == "Probe" or row["diff_srv_rate"] >= PORT_SCAN_DIFF_SRV:
        return "port_scan"
    if label == "DoS":
        return "syn_flood"
    return "ml_anomaly"


# A flow the binary model flags but the multiclass model calls "normal" is only
# reported when the binary model is this confident.
DISAGREE_MIN_PROB = 0.9


class MLDetector:
    def __init__(self, model_dir: str = MODEL_DIR,
                 idle_timeout: float = DEFAULT_CONFIG.flow_idle_timeout,
                 prob_threshold: float = DEFAULT_PROB_THRESHOLD,
                 cooldown_seconds: float = 10.0,
                 report_unclassified: bool = False,
                 corroborate: Optional[Callable[[str], Optional[str]]] = None,
                 threshold_path: Optional[str] = None) -> None:
        try:
            import joblib
            import pandas as pd
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("ML detection needs: pip install -r requirements.txt") from e
        self._pd = pd
        try:
            with open(os.path.join(model_dir, "model_meta.json")) as fh:
                self.meta = json.load(fh)
        except (OSError, ValueError) as e:
            raise RuntimeError(f"ML model metadata unreadable in {model_dir}: {e}") from e
        self.features: List[str] = self.meta["features"]
        self.labels: List[str] = self.meta.get("multiclass_labels", [])
        try:
            self.binary = joblib.load(os.path.join(model_dir, "ids_binary_model.joblib"))
            mc = os.path.join(model_dir, "ids_multiclass_model.joblib")
            self.multiclass = joblib.load(mc) if os.path.exists(mc) else None
        except Exception as e:   # corrupt file, missing xgboost/sklearn, version mismatch ...
            raise RuntimeError(f"ML model could not be loaded from {model_dir}: {e}") from e
        self.prob_threshold = prob_threshold
        # If set, the threshold is re-read from this file while running, so a change
        # made in the dashboard applies without restarting (overrides prob_threshold).
        self.threshold_path = threshold_path
        if threshold_path:
            self.prob_threshold = load_threshold(threshold_path)
        # Flows the model flags but that match none of port_scan / syn_flood / icmp_flood
        # are "ml_anomaly". They are noisy on loopback (the sensor also sees the dashboard's
        # own traffic and kernel replies), so they are dropped unless asked for.
        self.report_unclassified = report_unclassified
        # Optional hook into the rule engine's live per-source window (see main.py):
        # given a source IP, returns the rule attack type it currently matches
        # (e.g. "port_scan"), or None. Lets a borderline ML call that the
        # multiclass model would otherwise call "normal" be rescued -- and
        # correctly named -- when independent rule-engine evidence corroborates it.
        self.corroborate = corroborate
        self.cooldown_seconds = cooldown_seconds
        self.extractor = KddFeatureExtractor()
        self.flows = FlowTracker(idle_timeout)
        self._pending: List[Flow] = []
        self.flows.on_expire(self._pending.append)
        self._last_alert: Dict[Tuple[str, str], float] = {}
        self._now = 0.0   # newest packet time seen (flows finish lazily, so this != flow end)

    def process_record(self, rec: PacketRecord) -> List[dict]:
        self._now = max(self._now, rec.timestamp)
        if rec.proto == "ICMP":
            # The flow tracker merges all pings between two hosts into ONE flow, but NSL-KDD
            # (and a ping flood) is many connections: count each echo request as its own.
            # Replies are ignored so the responder is not blamed for answering.
            if rec.icmp_type == 8:
                f = Flow(("ICMP", rec.src_ip, rec.dst_ip, rec.timestamp), "ICMP", rec.src_ip,
                         rec.dst_ip, 0, 0, rec.timestamp, rec.timestamp)
                f.fwd_packets, f.fwd_bytes, f.icmp_type = 1, rec.length, 8
                self._pending.append(f)
        else:
            self.flows.update(rec)
        return self._drain()

    def flush(self) -> List[dict]:
        """Expire every open flow (call at the end of a pcap)."""
        self.flows.flush()
        return self._drain()

    def reset(self) -> None:
        self.flows = FlowTracker(self.flows.idle_timeout)
        self._pending = []
        self.flows.on_expire(self._pending.append)
        self.extractor = KddFeatureExtractor()
        self._last_alert.clear()
        self._now = 0.0

    def _drain(self) -> List[dict]:
        if not self._pending:
            return []
        done, self._pending[:] = list(self._pending), []
        rows, kept = [], []
        for flow in done:
            row = self.extractor.features(flow)
            if row is not None:
                rows.append(row)
                kept.append(flow)
        if not rows:
            return []
        if self.threshold_path:
            self.prob_threshold = load_threshold(self.threshold_path)
        df = self._pd.DataFrame(rows)[self.features]
        probs = self.binary.predict_proba(df)[:, 1]
        hits = [i for i, p in enumerate(probs) if p >= self.prob_threshold]
        if not hits:
            return []
        names = (self.multiclass.predict(df.iloc[hits]) if self.multiclass is not None
                 else [None] * len(hits))
        alerts = []
        for i, name in zip(hits, names):
            flow = kept[i]
            if isinstance(name, int) or str(name).isdigit():
                name = self.labels[int(name)]
            rule_attack = self.corroborate(flow.src_ip) if self.corroborate else None
            # The rule window is per SOURCE and "right now", but this flow may have
            # finished up to flow_idle_timeout ago and may be a different kind of
            # traffic. Only accept the rule's label if the flow ended inside the
            # current rule window (concurrent evidence) and fits the flow's protocol.
            if rule_attack is not None and (
                    self._now - flow.last_seen > DEFAULT_CONFIG.window_seconds
                    or (rule_attack == "icmp_flood") != (rows[i]["protocol_type"] == "icmp")):
                rule_attack = None
            if str(name) == "normal" and probs[i] < DISAGREE_MIN_PROB and rule_attack is None:
                continue
            # Concurrent rule evidence for this source names the attack when there is any
            # (measured counters beat the model's coarse DoS/Probe label); otherwise the
            # flow's own characteristics decide.
            attack = rule_attack or attack_type_for(str(name), rows[i])
            if attack == "ml_anomaly" and not self.report_unclassified:
                continue
            key = (flow.src_ip, attack)
            ts = flow.last_seen
            last = self._last_alert.get(key)
            if last is not None and ts - last < self.cooldown_seconds:
                continue
            self._last_alert[key] = ts
            alerts.append({
                "timestamp": ts,
                "source_ip": flow.src_ip,
                "attack_type": attack,
                "detector": "ml",
                "observed_value": round(float(probs[i]), 4),   # attack probability
                "threshold": self.prob_threshold,
                "window_sec": None,
                "severity": ml_severity(float(probs[i]), self.prob_threshold),
                "ml_label": str(name),
                "corroborated": rule_attack is not None,
            })
        return alerts
