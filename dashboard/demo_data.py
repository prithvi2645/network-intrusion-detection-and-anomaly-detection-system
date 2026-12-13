"""Generate sample IDS data in a SEPARATE temporary directory for --demo.

Never touches logs/alerts.csv. All timestamps are relative to "now", so the
dashboard always looks current. A background thread appends the odd new alert
to the demo alert file so the live behaviour ("N new alerts") can be shown.
"""
from __future__ import annotations

import csv
import json
import os
import random
import tempfile
import threading
import time
from datetime import datetime

from alerts import logger as lg
from dashboard.services import Paths

ATTACKER = {"port_scan": "192.168.56.101", "syn_flood": "192.168.56.102",
            "icmp_flood": "192.168.56.103"}
THRESHOLDS = {"port_scan": 10, "syn_flood": 50, "icmp_flood": 50}
WINDOW = 5


def _ts(epoch: float) -> str:
    return datetime.fromtimestamp(epoch).strftime(lg.TS_FORMAT)


def _attack_value(rng, attack):
    return {"port_scan": rng.randint(120, 900), "syn_flood": rng.randint(900, 6000),
            "icmp_flood": rng.randint(150, 900)}[attack]


def generate(directory: str, now: float | None = None) -> Paths:
    now = time.time() if now is None else now
    rng = random.Random(42)
    m = 60.0
    # (label, start_min_ago, end_min_ago, src_ip, detected)
    runs = [
        ("normal", 60, 50, "", True),
        ("port_scan", 48, 46, ATTACKER["port_scan"], True),
        ("normal", 44, 38, "", True),
        ("syn_flood", 36, 34, ATTACKER["syn_flood"], True),
        ("icmp_flood", 30, 28.5, ATTACKER["icmp_flood"], True),
        ("port_scan", 25, 24, "192.168.56.104", False),   # a run the IDS missed
    ]
    alerts, metrics, labels = [], [], []
    for label, a, b, src, detected in runs:
        start, end = now - a * m, now - b * m
        labels.append([_ts(start), _ts(end), label, src])
        t = start
        while t < end:                                   # tuning metrics, 5 s windows
            if label == "normal":
                for host in ("192.168.56.20", "192.168.56.21"):
                    metrics.append([_ts(t), host, rng.randint(1, 6), rng.randint(0, 12),
                                    rng.randint(5, 80), rng.randint(0, 8), WINDOW])
            else:
                v = _attack_value(rng, label)
                metrics.append([_ts(t), src, v if label == "port_scan" else rng.randint(1, 3),
                                v if label != "icmp_flood" else rng.randint(0, 2),
                                rng.randint(0, 5), v if label == "icmp_flood" else 0, WINDOW])
            t += WINDOW
        if label != "normal" and detected:
            t = start + rng.randint(6, 12)
            while t < end:                               # one alert per 10 s cooldown
                alerts.append((t, src, label, "rule", _attack_value(rng, label),
                               THRESHOLDS[label], WINDOW))
                t += 10
    # one false alarm in a normal run, and ML alerts (one for an unknown type)
    alerts.append((now - 41 * m, "192.168.56.20", "icmp_flood", "rule", 55, 50, WINDOW))
    alerts += [(now - 47.5 * m, ATTACKER["port_scan"], "port_scan", "ml", None, None, None),
               (now - 35 * m, ATTACKER["syn_flood"], "syn_flood", "ml", None, None, None),
               (now - 20 * m, "192.168.56.77", "ml_anomaly", "ml", None, None, None),
               (now - 12 * m, "192.168.56.77", "port_scan", "ml", None, None, None)]
    t = now - 3.5 * m                                    # a burst that is still recent
    while t < now - 5:
        alerts.append((t, ATTACKER["icmp_flood"], "icmp_flood", "rule", _attack_value(rng, "icmp_flood"),
                       THRESHOLDS["icmp_flood"], WINDOW))
        t += 10
    alerts.sort(key=lambda r: r[0])

    os.makedirs(directory, exist_ok=True)
    paths = Paths(*(os.path.join(directory, n) for n in
                    ("alerts.csv", "thresholds.json", "labels.csv",
                     "tuning_metrics.csv", "traffic_stats.csv")))

    def write(path, header, rows):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows(rows)

    write(paths.alerts, lg.LEGACY_ALERT_FIELDS,
          [[_ts(r[0]), *[("" if v is None else v) for v in r[1:]]] for r in alerts])
    write(paths.labels, ["start", "end", "label", "src_ip"], labels)
    write(paths.metrics, lg.METRIC_FIELDS, metrics)
    with open(paths.thresholds, "w", encoding="utf-8") as f:
        json.dump({"window_sec": WINDOW, "thresholds": THRESHOLDS}, f, indent=2)

    stats, t = [], now - 60 * m
    while t <= now:
        under_attack = any(a * m >= now - t >= b * m and lab != "normal" for lab, a, b, _, _ in runs)
        pk = rng.randint(2000, 9000) * 5 if under_attack else rng.randint(300, 700) * 5
        tcp = int(pk * rng.uniform(0.6, 0.8))
        icmp = int(pk * rng.uniform(0.01, 0.05))
        stats.append([_ts(t), pk, pk * rng.randint(300, 700), tcp, pk - tcp - icmp, icmp,
                      rng.randint(8, 14)])
        t += 5 * 6   # one row every 30 s keeps the demo file small
    write(paths.stats, ["timestamp", "packets", "bytes", "tcp", "udp", "icmp", "active_sources"], stats)
    return paths


def start_live_appender(alert_path: str, every: float = 9.0) -> threading.Thread:
    """Append an occasional alert to the DEMO file only (never a real log)."""
    rng = random.Random()

    def loop():
        while True:
            time.sleep(every)
            attack = rng.choice(list(ATTACKER))
            with open(alert_path, "a", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow([_ts(time.time()), ATTACKER[attack], attack, "rule",
                                        _attack_value(rng, attack), THRESHOLDS[attack], WINDOW])
    th = threading.Thread(target=loop, daemon=True)
    th.start()
    return th


def make_demo(live: bool = False) -> Paths:
    """Create the demo files in a fresh temp dir. The fake live appender is opt-in."""
    paths = generate(tempfile.mkdtemp(prefix="ids_demo_"))
    if live:
        start_live_appender(paths.alerts)
    return paths
