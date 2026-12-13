"""
alerts/logger.py -- alert logging, threshold tuning and evaluation for the
Network IDS.

Three jobs:

1. AlertLogger     Writes every alert to logs/alerts.csv
                   (timestamp, source IP, attack type, detector + tuning columns).
2. MetricsRecorder Saves the per-source counters that rules.py computes each
                   window to logs/tuning_metrics.csv, so thresholds can be set
                   from real lab traffic instead of guessed.
3. Tuning / evaluation helpers: suggest thresholds from labelled lab runs, and
                   check the alert log against those same labelled runs.

------------------------------------------------------------------------
Rules for whoever calls this module (Members 1, 2 and 4)
------------------------------------------------------------------------
* Counter names: record() needs distinct_ports, syn_count, ack_count and
  icmp_count. The capture module's names distinct_dst_ports and
  icmp_echo_request_count are accepted and renamed automatically. A missing
  counter raises KeyError (it is never silently recorded as 0).
* Windows: record ONE row per source per NON-OVERLAPPING window, and always
  pass window_sec. Thresholds are only valid for the window length they were
  tuned with; thresholds.json stores it and load_thresholds() checks it.
* Time: record() and log_alert() use the wall clock unless you pass now=.
  When replaying a pcap, pass the PACKET timestamp as now= so rows line up with
  the labels file. For live runs, write labels using the HOST machine's clock,
  not the Kali VM's.
* Rules are strict greater-than: fire when counter > threshold. Use
  resolve_attacks(): each rule reads its own protocol-specific counter.

------------------------------------------------------------------------
Tuning workflow (Phase 4, using Member 1's test traffic)
------------------------------------------------------------------------
  a) In main.py, start the IDS with a MetricsRecorder and call
     recorder.record(src_ip, counters, window_sec=W) once per source per window.
  b) Member 1 runs the scenarios (normal browsing, nmap, hping3 SYN flood,
     ICMP flood) and notes the start/end time of each run in a labels file:

         start,end,label,src_ip
         2025-01-10 14:00:00,2025-01-10 14:05:00,normal,
         2025-01-10 14:06:00,2025-01-10 14:07:00,port_scan,192.168.56.101
         2025-01-10 14:08:00,2025-01-10 14:09:00,syn_flood,192.168.56.101
         2025-01-10 14:10:00,2025-01-10 14:11:00,icmp_flood,192.168.56.101

     label is one of: normal, port_scan, syn_flood, icmp_flood.
     src_ip is REQUIRED for attack runs (otherwise every source in that time
     range, including legitimate traffic, would be treated as attack). It may
     be blank for normal runs (= any source).

  c) From the project root, run:
         python alerts/logger.py tune --labels logs/labels.csv

     It prints the largest value normal traffic reached, the low end of each
     attack, a suggested threshold, and the resulting precision / recall / FPR,
     then writes logs/thresholds.json. rules.py loads it with load_thresholds().

  d) After running the IDS over the same labelled runs, check the alert log:
         python alerts/logger.py evaluate --labels logs/labels.csv

Standard library only.
"""

import argparse
import csv
import json
import math
import os
import threading
import warnings
from datetime import datetime, timedelta

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

LOG_DIR = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "logs"))
ALERT_LOG = os.path.join(LOG_DIR, "alerts.csv")
METRICS_LOG = os.path.join(LOG_DIR, "tuning_metrics.csv")
THRESHOLDS_FILE = os.path.join(LOG_DIR, "thresholds.json")

TS_FORMAT = "%Y-%m-%d %H:%M:%S"

# First four columns match the project description; the rest help tuning.
LEGACY_ALERT_FIELDS = [
    "timestamp", "source_ip", "attack_type", "detector",
    "observed_value", "threshold", "window_sec",
]
# `severity` is decided by the detection engine (see compute_severity), never by the dashboard.
ALERT_FIELDS = LEGACY_ALERT_FIELDS + ["severity"]
SEVERITIES = ("Low", "Medium", "High", "Critical")

# Counters recorded each window.
METRIC_COUNTERS = ("distinct_ports", "syn_count", "ack_count", "icmp_count")
METRIC_FIELDS = ["timestamp", "source_ip", *METRIC_COUNTERS, "window_sec"]

# Names used by the capture module's interface doc -> names used here.
COUNTER_ALIASES = {
    "distinct_dst_ports": "distinct_ports",
    "icmp_echo_request_count": "icmp_count",
}

ATTACK_TYPES = ("port_scan", "syn_flood", "icmp_flood")

# Which recorded counter each attack is tuned on.
ATTACK_METRIC = {
    "port_scan": "distinct_ports",
    "syn_flood": "syn_count",
    "icmp_flood": "icmp_count",
}

# Fallback defaults used until tuning has been run (per window).
DEFAULT_THRESHOLDS = {
    "port_scan": 20,    # distinct destination ports per source
    "syn_flood": 100,   # SYN packets per source
    "icmp_flood": 50,   # ICMP echo requests per source
}

# Tuned thresholds are never allowed below these. Without a floor, a normal run
# that never touches a counter (max = 0) would give a threshold of 1 and alert
# on a couple of pings. Adjust to suit your network.
MIN_THRESHOLDS = {"port_scan": 10, "syn_flood": 50, "icmp_flood": 50}

# Attack "low end" is the 5th percentile, not the minimum, so one partial or
# slow window does not decide the threshold.
ATTACK_LOW_PCT = 5

# Seconds ignored at the start and end of each ATTACK run when tuning
# (the first and last windows are usually only partly filled).
DEFAULT_EDGE_TRIM_SEC = 5

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def _now():
    return datetime.now().strftime(TS_FORMAT)


def normalize_counters(counters):
    """Rename capture-module counter names to the names used in this module."""
    return {COUNTER_ALIASES.get(k, k): v for k, v in counters.items()}


def _migrate_legacy_alerts(path):
    """Add the `severity` column to an alert log written before it existed.

    Old rows get a severity from observed / threshold; rows without both numbers (old ML alerts) get an empty value,
    which the dashboard shows as Unrated. Written to a temp file then renamed, so
    the log is never left half-converted.
    """
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    tmp = path + ".migrate"
    with open(tmp, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=ALERT_FIELDS)
        w.writeheader()
        for r in rows:
            sev = fallback_severity(r.get("observed_value"), r.get("threshold"))
            w.writerow({**{k: r.get(k, "") for k in LEGACY_ALERT_FIELDS}, "severity": sev})
    os.replace(tmp, path)


def _open_csv_append(path, fields):
    """Open a CSV for appending, writing the header if the file is new/empty.

    Refuses to append to an existing file whose columns differ, so rows are
    never written under the wrong header.
    """
    path = os.path.abspath(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    is_new = not os.path.exists(path) or os.path.getsize(path) == 0
    if not is_new:
        with open(path, newline="", encoding="utf-8") as f:
            header = next(csv.reader(f), [])
        if header == LEGACY_ALERT_FIELDS and list(fields) == ALERT_FIELDS:
            _migrate_legacy_alerts(path)
        elif header != list(fields):
            raise ValueError(
                f"{path} has columns {header} but {list(fields)} are expected. "
                "Move or delete the old file and run again.")
    f = open(path, "a", newline="", encoding="utf-8")
    writer = csv.DictWriter(f, fieldnames=fields)
    if is_new:
        writer.writeheader()
        f.flush()
    return f, writer


# --------------------------------------------------------------------------
# Alert logger
# --------------------------------------------------------------------------


class AlertLogger:
    """Thread-safe CSV alert log.

    cooldown_sec: suppress repeat alerts for the same (source_ip, attack_type)
    within this many seconds, so a 60-second flood is one alert per cooldown
    period rather than thousands of rows. Set to 0 to log everything.
    NOTE: because of the cooldown, rows in alerts.csv are NOT one per window.
    Judge detection with `evaluate` (time overlap), not by counting rows.

    now: epoch seconds. Pass the packet timestamp when replaying a pcap.
    """

    def __init__(self, path=ALERT_LOG, cooldown_sec=10, echo=True):
        self.path = path
        self.cooldown_sec = cooldown_sec
        self.echo = echo
        self._lock = threading.Lock()
        self._last_logged = {}  # (src_ip, attack_type) -> epoch seconds
        self._file, self._writer = _open_csv_append(path, ALERT_FIELDS)

    def log_alert(self, source_ip, attack_type, detector="rule",
                  observed_value=None, threshold=None, window_sec=None,
                  now=None, severity=None):
        """Write one alert. Returns True if logged, False if suppressed.

        severity: one of SEVERITIES, calculated by the detector (compute_severity /
        ml_severity). If omitted it is derived from observed/threshold, never guessed.
        """
        if detector not in ("rule", "ml"):
            raise ValueError("detector must be 'rule' or 'ml'")
        if severity is None:
            severity = fallback_severity(observed_value, threshold)
        elif severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")

        now = datetime.now().timestamp() if now is None else now
        key = (source_ip, attack_type)

        with self._lock:
            last = self._last_logged.get(key)
            if last is not None and now - last < self.cooldown_sec:
                return False
            self._last_logged[key] = now

            row = {
                "timestamp": datetime.fromtimestamp(now).strftime(TS_FORMAT),
                "source_ip": source_ip,
                "attack_type": attack_type,
                "detector": detector,
                "observed_value": "" if observed_value is None else observed_value,
                "threshold": "" if threshold is None else threshold,
                "window_sec": "" if window_sec is None else window_sec,
                "severity": severity or "",
            }
            self._writer.writerow(row)
            self._file.flush()

        if self.echo:
            extra = ""
            if observed_value is not None and threshold is not None:
                extra = f" ({observed_value} > {threshold})"
            print(f"[ALERT] {row['timestamp']} {attack_type} from "
                  f"{source_ip} [{detector}] severity={severity or 'n/a'}{extra}", flush=True)
        return True

    def close(self):
        with self._lock:
            if not self._file.closed:
                self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def read_alerts(path=ALERT_LOG):
    """Read the alert log into a list of dicts (used by the dashboard)."""
    if not os.path.exists(path):
        return []
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def count_by_attack(path=ALERT_LOG):
    """Return {attack_type: count} for the dashboard."""
    counts = {}
    for row in read_alerts(path):
        counts[row["attack_type"]] = counts.get(row["attack_type"], 0) + 1
    return counts


# --------------------------------------------------------------------------
# Rule helper shared by rules.py and the tuning code
# --------------------------------------------------------------------------


# Counter each rule really compares to its threshold. Live detection prefers the
# protocol-aware counters from capture.flow_tracker; the tuning workflow only records
# ATTACK_METRIC counters, so those are the fallback when the richer ones are absent.
#   port_scan  distinct ports PROBED on one target host (replies never count)
#   syn_flood  pure SYNs sent to ONE (host, port): a flood hammers a service, a scan
#              sends one SYN per port, so a scan can never look like a flood
#   icmp_flood ICMP echo REQUESTS (type 8); echo replies never count
RULE_COUNTER = {
    "port_scan": ("scan_distinct_ports", "distinct_ports"),
    "syn_flood": ("syn_top_target_count", "syn_count"),
    "icmp_flood": ("icmp_count",),
}


def rule_value(counters, attack):
    """The number the `attack` rule compares to its threshold for this source."""
    c = normalize_counters(counters)
    for name in RULE_COUNTER[attack]:
        if name in c:
            return c[name]
    return 0


def resolve_attacks(counters, thresholds=None):
    """Attack types that fire for one source in one window, strongest first.

    Strict greater-than. Each rule looks only at its own protocol-specific counter,
    so rules cannot override one another: a source that scans AND floods gets both
    alerts. "Strongest" = largest observed/threshold ratio, which makes the first
    entry (used when a single label is needed) a measured choice, not a fixed priority.
    """
    t = thresholds or DEFAULT_THRESHOLDS
    fired = [(rule_value(counters, a) / t[a] if t[a] else float("inf"), a)
             for a in ATTACK_TYPES if rule_value(counters, a) > t[a]]
    return [a for _, a in sorted(fired, key=lambda x: -x[0])]


# --------------------------------------------------------------------------
# Severity (calculated by the detection engine)
# --------------------------------------------------------------------------

# score = intensity as a multiple of the detection threshold. Boundaries below.
SEVERITY_BOUNDS = ((100.0, "Critical"), (25.0, "High"), (5.0, "Medium"), (0.0, "Low"))


def severity_from_score(score):
    for bound, label in SEVERITY_BOUNDS:
        if score >= bound:
            return label
    return "Low"


def severity_rank(label):
    return SEVERITIES.index(label) if label in SEVERITIES else -1


def compute_severity(observed, threshold, window_sec, span_sec):
    """Severity of a rule alert -> (label, score).

    Two intensity measures, both expressed as a multiple of the threshold:
      volume = observed / threshold          how far over the limit the count is
      speed  = rate / (threshold / window)   observed per second over the time the
               events actually took, against the rate the threshold itself implies
               (a threshold of 100 per 10 s window = 10 per second)
    The score is the larger of the two, so a short fast burst that has only just
    crossed the threshold still rates high, and a slow trickle that barely crosses
    it rates Low. Span is floored at 0.05 s so a single instant cannot give an infinite rate.
    Low < 5x, Medium < 25x, High < 100x, Critical >= 100x the threshold.
    """
    if observed is None or not threshold or threshold <= 0:
        return None, None
    volume = observed / threshold
    speed = 0.0
    if window_sec:
        speed = (observed / max(span_sec or 0.0, 0.05)) / (threshold / window_sec)
    score = max(volume, speed)
    return severity_from_score(score), score


def ml_severity(probability, prob_threshold):
    """Severity of an ML alert from how far its attack probability is above the
    decision threshold (0 = right at it, 1 = certain). Capped at High: a probability
    alone cannot show traffic volume, so Critical is left to rule-measured intensity."""
    if probability is None:
        return None
    room = max(1.0 - prob_threshold, 1e-9)
    conf = (probability - prob_threshold) / room
    return "Low" if conf < 0.4 else "Medium" if conf < 0.75 else "High"


def fallback_severity(observed, threshold):
    """Severity when only observed/threshold are known (legacy callers)."""
    if observed in (None, "") or threshold in (None, "", 0):
        return ""
    try:
        return severity_from_score(float(observed) / float(threshold))
    except (TypeError, ValueError, ZeroDivisionError):
        return ""


# --------------------------------------------------------------------------
# Metrics recorder (tuning mode)
# --------------------------------------------------------------------------


class MetricsRecorder:
    """Records per-source window counters for threshold tuning.

    Call record() once per source per (non-overlapping) window, e.g. from
    rules.py:

        recorder.record("192.168.56.101", {
            "distinct_ports": 412, "syn_count": 415,
            "ack_count": 3, "icmp_count": 0,
        }, window_sec=5)

    All four counters are required. Pass now= (packet time) when replaying.
    """

    def __init__(self, path=METRICS_LOG):
        self.path = path
        self._lock = threading.Lock()
        self._file, self._writer = _open_csv_append(path, METRIC_FIELDS)

    def record(self, source_ip, counters, window_sec=None, now=None):
        counters = normalize_counters(counters)
        missing = [n for n in METRIC_COUNTERS if n not in counters]
        if missing:
            raise KeyError(
                f"counters missing {missing}; got {sorted(counters)}. "
                f"Required: {list(METRIC_COUNTERS)}")

        now = datetime.now().timestamp() if now is None else now
        row = {
            "timestamp": datetime.fromtimestamp(now).strftime(TS_FORMAT),
            "source_ip": source_ip,
            "window_sec": "" if window_sec is None else window_sec,
        }
        for name in METRIC_COUNTERS:
            row[name] = counters[name]
        with self._lock:
            self._writer.writerow(row)
            self._file.flush()

    def close(self):
        with self._lock:
            if not self._file.closed:
                self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# --------------------------------------------------------------------------
# Threshold tuning
# --------------------------------------------------------------------------


def _parse_ts(text):
    """Parse 'YYYY-MM-DD HH:MM:SS' or ISO 'YYYY-MM-DDTHH:MM:SS' (record_session.py)."""
    return datetime.fromisoformat(text.strip())


def load_labels(path):
    """Load Member 1's run log: start, end, label, src_ip.

    src_ip is required for attack runs and optional for normal runs.
    """
    labels = []
    with open(path, newline="", encoding="utf-8") as f:
        for n, r in enumerate(csv.DictReader(f), start=2):  # line 1 = header
            label = r["label"].strip().lower()
            if label != "normal" and label not in ATTACK_TYPES:
                raise ValueError(
                    f"Line {n}: unknown label '{label}'. Use normal, "
                    + ", ".join(ATTACK_TYPES))
            src_ip = (r.get("src_ip") or "").strip()
            if label != "normal" and not src_ip:
                raise ValueError(
                    f"Line {n}: attack run '{label}' needs a src_ip. A blank "
                    "src_ip would label every source in that time range, "
                    "including legitimate traffic, as attack.")
            start = _parse_ts(r.get("start") or r.get("start_time") or "")
            end = _parse_ts(r.get("end") or r.get("end_time") or "")
            if end < start:
                raise ValueError(f"Line {n}: end is before start.")
            labels.append({"start": start, "end": end,
                           "label": label, "src_ip": src_ip})
    return labels


def _label_for(row_time, row_ip, labels, edge_trim_sec=0):
    """Label of the run this row belongs to, or None if it should be ignored.

    Rows in the first/last edge_trim_sec of an ATTACK run are ignored because
    those windows are only partly filled.
    """
    for lb in labels:
        if lb["start"] <= row_time <= lb["end"]:
            if not lb["src_ip"] or lb["src_ip"] == row_ip:
                if lb["label"] != "normal" and edge_trim_sec:
                    from_start = (row_time - lb["start"]).total_seconds()
                    to_end = (lb["end"] - row_time).total_seconds()
                    if from_start < edge_trim_sec or to_end < edge_trim_sec:
                        return None
                return lb["label"]
    return None  # outside every labelled run -> ignored


def load_labelled_metrics(metrics_path, labels, edge_trim_sec=0):
    """Return a list of (label, counters dict) for rows inside labelled runs.

    Each counters dict has the four counters plus "window_sec" (float or None).
    """
    rows = []
    with open(metrics_path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            label = _label_for(_parse_ts(r["timestamp"]), r["source_ip"],
                               labels, edge_trim_sec)
            if label is None:
                continue
            counters = {m: float(r[m] or 0) for m in METRIC_COUNTERS}
            ws = (r.get("window_sec") or "").strip()
            counters["window_sec"] = float(ws) if ws else None
            rows.append((label, counters))
    return rows


def _percentile(values, pct):
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * pct / 100.0
    lo, hi = math.floor(k), math.ceil(k)
    return s[lo] if lo == hi else s[lo] + (s[hi] - s[lo]) * (k - lo)


def evaluate_threshold(threshold, attack, rows, scan_threshold=None):
    """Confusion matrix for 'value > threshold' on one attack type.

    Positives: windows labelled `attack`.
    Negatives: windows labelled `normal`.
    For syn_flood, when scan_threshold is given the port_scan precedence is
    modelled too: a window whose distinct_ports exceeds scan_threshold does
    not fire syn_flood, and windows labelled port_scan count as negatives, so
    a scan that still trips the SYN-flood rule shows up as a false positive.
    Without scan_threshold, windows from other attacks are skipped.
    """
    metric = ATTACK_METRIC[attack]
    suppress = attack == "syn_flood" and scan_threshold is not None
    tp = fn = fp = tn = 0
    for label, c in rows:
        fired = c[metric] > threshold
        if suppress and c["distinct_ports"] > scan_threshold:
            fired = False
        if label == attack:
            tp += fired
            fn += not fired
        elif label == "normal" or (suppress and label == "port_scan"):
            fp += fired
            tn += not fired
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) else 0.0)
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {"tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1, "fpr": fpr}


def suggest_threshold(attack, rows, margin=1.5, scan_threshold=None):
    """Pick a threshold for one attack from labelled windows.

    - Clean separation (max normal < low end of attack): take
      max_normal * margin, but never above the midpoint, so there is headroom
      on both sides.
    - Overlap: use the 99th percentile of normal traffic (keeps false alarms
      rare) and report the recall that costs you.
    - The result is never below MIN_THRESHOLDS[attack].
    The attack "low end" is the ATTACK_LOW_PCT-th percentile, not the minimum.
    Returns (threshold, info dict) or (None, info) if data is missing.
    """
    metric = ATTACK_METRIC[attack]
    normal = [c[metric] for lb, c in rows if lb == "normal"]
    attack_vals = [c[metric] for lb, c in rows if lb == attack]

    if not normal or not attack_vals:
        return None, {"error": "need both 'normal' and "
                               f"'{attack}' windows in the labelled data",
                      "normal_windows": len(normal),
                      "attack_windows": len(attack_vals)}

    max_normal = max(normal)
    attack_low = _percentile(attack_vals, ATTACK_LOW_PCT)
    info = {
        "metric": metric,
        "normal_windows": len(normal),
        "attack_windows": len(attack_vals),
        "normal_max": max_normal,
        "normal_p99": _percentile(normal, 99),
        "attack_min": min(attack_vals),
        "attack_low": attack_low,
        "attack_median": _percentile(attack_vals, 50),
    }

    if max_normal < attack_low:
        threshold = min(max_normal * margin, (max_normal + attack_low) / 2)
        threshold = max(threshold, max_normal + 1)
        info["separation"] = "clean"
    else:
        threshold = info["normal_p99"]
        info["separation"] = "overlap"

    floor = MIN_THRESHOLDS[attack]
    info["floor_applied"] = threshold < floor
    threshold = int(math.ceil(max(threshold, floor)))
    info["threshold"] = threshold
    info["metrics_at_threshold"] = evaluate_threshold(
        threshold, attack, rows, scan_threshold)
    return threshold, info


def _fmt_window(w):
    return None if w is None else (int(w) if float(w).is_integer() else w)


def run_tuning(metrics_path, labels_path, out_path=None, margin=1.5,
               edge_trim_sec=DEFAULT_EDGE_TRIM_SEC):
    labels = load_labels(labels_path)
    rows = load_labelled_metrics(metrics_path, labels, edge_trim_sec)
    if not rows:
        print("No metric rows fall inside the labelled time ranges. "
              "Check the timestamps in the labels file.")
        return {}

    # Thresholds are only valid for the window length they were tuned on.
    windows = sorted({c["window_sec"] for _, c in rows
                      if c["window_sec"] is not None})
    if len(windows) == 1:
        window_sec = _fmt_window(windows[0])
    else:
        window_sec = None
        if not windows:
            print("WARNING: window_sec was not recorded, so thresholds.json "
                  "cannot say which window length they belong to.")
        else:
            print(f"WARNING: metrics contain several window lengths {windows}. "
                  "Re-record with one window length.")

    print(f"Loaded {len(rows)} labelled windows "
          f"(window_sec={window_sec}, edges trimmed {edge_trim_sec}s).\n")
    result = {}
    thresholds = {}

    for attack in ATTACK_TYPES:  # port_scan first: syn_flood depends on it
        scan_thr = thresholds.get("port_scan")
        thr, info = suggest_threshold(attack, rows, margin, scan_thr)
        result[attack] = info
        print(f"== {attack} (counter: {ATTACK_METRIC[attack]}) ==")
        if thr is None:
            print(f"   skipped: {info['error']} "
                  f"(normal={info['normal_windows']}, "
                  f"attack={info['attack_windows']})")
            print(f"   using default threshold {DEFAULT_THRESHOLDS[attack]}\n")
            thresholds[attack] = DEFAULT_THRESHOLDS[attack]
            continue
        m = info["metrics_at_threshold"]
        print(f"   normal traffic:  max={info['normal_max']:g}  "
              f"p99={info['normal_p99']:g}")
        print(f"   attack traffic:  min={info['attack_min']:g}  "
              f"low-end(p{ATTACK_LOW_PCT})={info['attack_low']:g}  "
              f"median={info['attack_median']:g}")
        print(f"   separation:      {info['separation']}")
        print(f"   suggested threshold: {thr}"
              + ("  (raised to the minimum floor)"
                 if info["floor_applied"] else ""))
        print(f"   at threshold:    precision={m['precision']:.2f}  "
              f"recall={m['recall']:.2f}  F1={m['f1']:.2f}  "
              f"FPR={m['fpr']:.3f}  (TP={m['tp']} FN={m['fn']} "
              f"FP={m['fp']} TN={m['tn']})")
        if info["separation"] == "overlap":
            print("   WARNING: normal and attack ranges overlap. Consider a "
                  "longer window, a rate/ratio rule, or more normal samples.")
        if thr > info["attack_low"]:
            print("   WARNING: threshold is above the low end of the attack "
                  "values, so some attack windows will be missed. Check the "
                  "floor in MIN_THRESHOLDS or record stronger attack runs.")
        print()
        thresholds[attack] = thr

    if out_path:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"window_sec": window_sec, "thresholds": thresholds},
                      f, indent=2)
        print(f"Thresholds written to {out_path}")
    return result


def load_thresholds(path=THRESHOLDS_FILE, expected_window_sec=None,
                    strict=False):
    """For rules.py: tuned thresholds if present, otherwise the defaults.

    Pass expected_window_sec (the window length rules.py is using). If the file
    was tuned for a different window, a warning is issued, or ValueError is
    raised when strict=True. Reads both the current format
    {"window_sec": W, "thresholds": {...}} and the old flat format.
    """
    thresholds = dict(DEFAULT_THRESHOLDS)
    if not os.path.exists(path):
        return thresholds
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    tuned_window = None
    if isinstance(data.get("thresholds"), dict):
        tuned_window = data.get("window_sec")
        data = data["thresholds"]
    thresholds.update({k: v for k, v in data.items() if k in ATTACK_TYPES})

    if expected_window_sec is not None:
        if tuned_window is None:
            msg = ("thresholds.json does not say which window length it was "
                   "tuned for; they may not match "
                   f"window_sec={expected_window_sec}.")
        elif float(tuned_window) != float(expected_window_sec):
            msg = (f"thresholds were tuned for window_sec={tuned_window} but "
                   f"the IDS is using window_sec={expected_window_sec}. "
                   "Re-run tuning.")
        else:
            msg = None
        if msg:
            if strict:
                raise ValueError(msg)
            warnings.warn(msg, stacklevel=2)
    return thresholds


# --------------------------------------------------------------------------
# Evaluation of the alert log against labelled runs
# --------------------------------------------------------------------------


def evaluate_alerts(alert_path, labels_path, grace_sec=10):
    """Check alerts.csv against the labelled runs (time overlap, not row counts).

    Attack run: detected if an alert of that attack_type from that source falls
    in [start, end + grace_sec]; also reports the delay to the first alert and
    any OTHER alert types that fired for that source during the run.
    Normal run: every alert in [start, end] counts as a false alarm.
    """
    labels = load_labels(labels_path)
    alerts = []
    for r in read_alerts(alert_path):
        try:
            alerts.append((_parse_ts(r["timestamp"]), r["source_ip"],
                           r["attack_type"]))
        except (KeyError, ValueError):
            continue

    results = []
    for lb in labels:
        limit = (lb["end"] if lb["label"] == "normal"
                 else lb["end"] + timedelta(seconds=grace_sec))
        in_run = [a for a in alerts
                  if lb["start"] <= a[0] <= limit
                  and (not lb["src_ip"] or a[1] == lb["src_ip"])]
        entry = {"label": lb["label"], "start": lb["start"].strftime(TS_FORMAT),
                 "end": lb["end"].strftime(TS_FORMAT), "src_ip": lb["src_ip"]}
        if lb["label"] == "normal":
            entry["false_alarms"] = len(in_run)
            entry["alert_types"] = sorted({a[2] for a in in_run})
        else:
            hits = [a for a in in_run if a[2] == lb["label"]]
            entry["detected"] = bool(hits)
            entry["delay_sec"] = (
                (min(a[0] for a in hits) - lb["start"]).total_seconds()
                if hits else None)
            entry["also_fired"] = sorted({a[2] for a in in_run} - {lb["label"]})
        results.append(entry)

    for e in results:
        head = f"{e['label']:<10} {e['start']} -> {e['end']}"
        if e["label"] == "normal":
            print(f"{head}  false alarms: {e['false_alarms']}"
                  + (f" {e['alert_types']}" if e["false_alarms"] else ""))
        elif e["detected"]:
            extra = f"  also fired: {e['also_fired']}" if e["also_fired"] else ""
            print(f"{head}  DETECTED after {e['delay_sec']:g}s{extra}")
        else:
            extra = f"  (other alerts: {e['also_fired']})" if e["also_fired"] else ""
            print(f"{head}  MISSED{extra}")
    attacks = [e for e in results if e["label"] != "normal"]
    if attacks:
        got = sum(e["detected"] for e in attacks)
        print(f"\nDetected {got} of {len(attacks)} attack runs.")
    return results


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def main():
    p = argparse.ArgumentParser(description="IDS alert log utilities")
    sub = p.add_subparsers(dest="cmd", required=True)

    t = sub.add_parser("tune", help="suggest thresholds from labelled lab runs")
    t.add_argument("--metrics", default=METRICS_LOG)
    t.add_argument("--labels", required=True,
                   help="CSV: start,end,label,src_ip")
    t.add_argument("--out", default=THRESHOLDS_FILE)
    t.add_argument("--margin", type=float, default=1.5,
                   help="multiplier on max normal value (default 1.5)")
    t.add_argument("--trim-edges", type=float, default=DEFAULT_EDGE_TRIM_SEC,
                   help="seconds ignored at the start/end of each attack run "
                        f"(default {DEFAULT_EDGE_TRIM_SEC})")

    e = sub.add_parser("evaluate",
                       help="check alerts.csv against the labelled runs")
    e.add_argument("--log", default=ALERT_LOG)
    e.add_argument("--labels", required=True)
    e.add_argument("--grace", type=float, default=10,
                   help="seconds after a run ends in which alerts still count")

    s = sub.add_parser("summary", help="count alerts per attack type")
    s.add_argument("--log", default=ALERT_LOG)

    args = p.parse_args()
    if args.cmd == "tune":
        run_tuning(args.metrics, args.labels, args.out, args.margin,
                   args.trim_edges)
    elif args.cmd == "evaluate":
        evaluate_alerts(args.log, args.labels, args.grace)
    elif args.cmd == "summary":
        counts = count_by_attack(args.log)
        if not counts:
            print("No alerts logged.")
        for k, v in sorted(counts.items()):
            print(f"{k}: {v}")


if __name__ == "__main__":
    main()
