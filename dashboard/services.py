"""Read-only data layer for the dashboard: parsing and aggregation as pure functions.

Nothing here writes to the alert log, thresholds, labels or metrics files.
Everything read from a CSV is untrusted text; the UI renders it with textContent.
"""
from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import statistics
import threading
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional

from alerts import logger as lg

TS_FORMAT = lg.TS_FORMAT
RANGES = {"5m": 300, "15m": 900, "1h": 3600, "all": None}
BUCKET_STEPS = [10, 30, 60, 120, 300, 600, 1800, 3600, 10800, 21600, 43200, 86400]
MAX_PAGE = 100
DEFAULT_PAGE = 25
REQUIRED_COLUMNS = ("timestamp", "source_ip", "attack_type")
SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Unrated": 0}


@dataclass(frozen=True)
class Paths:
    alerts: str = lg.ALERT_LOG
    thresholds: str = lg.THRESHOLDS_FILE
    labels: str = os.path.join(lg.LOG_DIR, "labels.csv")
    metrics: str = lg.METRICS_LOG
    stats: str = os.path.join(lg.LOG_DIR, "traffic_stats.csv")


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

_cache: Dict[tuple, tuple] = {}
_cache_lock = threading.Lock()


def _signature(*paths: str):
    sig = []
    for p in paths:
        try:
            st = os.stat(p)
            sig.append((p, st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append((p, None, None))
    return tuple(sig)


def cached(name: str, paths, compute):
    """Re-run compute() only when a file's mtime or size changed."""
    sig = _signature(*paths)
    with _cache_lock:
        hit = _cache.get((name, tuple(paths)))
        if hit and hit[0] == sig:
            return hit[1]
    value = compute()
    with _cache_lock:
        _cache[(name, tuple(paths))] = (sig, value)
    return value


def to_float(text) -> Optional[float]:
    try:
        v = float(str(text).strip())
    except (TypeError, ValueError):
        return None
    return v if v == v and v not in (float("inf"), float("-inf")) else None


def parse_time(text) -> Optional[float]:
    """Naive host-local 'YYYY-MM-DD HH:MM:SS' (or ISO) -> epoch seconds."""
    try:
        return datetime.fromisoformat(str(text).strip()).timestamp()
    except (TypeError, ValueError):
        return None


def fmt_time(epoch: Optional[float]) -> Optional[str]:
    return None if epoch is None else datetime.fromtimestamp(epoch).strftime(TS_FORMAT)


def severity(observed, threshold):
    """LEGACY fallback (label, ratio) for rows that carry no `severity` column.

    New alerts get their severity from the detection engine (alerts.logger.
    compute_severity / ml_severity) and it is stored in the CSV; the dashboard only
    displays it. Unrated when either value is missing or threshold <= 0."""
    if observed is None or threshold is None or threshold <= 0:
        return "Unrated", None
    ratio = observed / threshold
    return ("High" if ratio >= 10 else "Medium" if ratio >= 3 else "Low"), ratio


def type_group(attack_type: str) -> str:
    return attack_type if attack_type in lg.ATTACK_TYPES else "other"


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


def parse_alerts_text(text: str) -> dict:
    """Parse alerts.csv text. Skips malformed rows and a partially written last line."""
    if text and not text.endswith("\n"):
        text = text[: text.rfind("\n") + 1]  # last line may still be being written
    rows, skipped = [], 0
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        return {"rows": [], "skipped": 0, "error": None}
    if any(c not in reader.fieldnames for c in REQUIRED_COLUMNS):
        return {"rows": [], "skipped": 0,
                "error": "alerts file is missing required columns"}
    try:
        for r in reader:
            epoch = parse_time(r.get("timestamp"))
            ip = (r.get("source_ip") or "").strip()
            atype = (r.get("attack_type") or "").strip()
            if None in r or epoch is None or not ip or not atype \
                    or any(v is None for v in r.values()):
                skipped += 1
                continue
            obs, thr = to_float(r.get("observed_value")), to_float(r.get("threshold"))
            legacy, ratio = severity(obs, thr)
            stored = (r.get("severity") or "").strip().capitalize()
            sev = stored if stored in lg.SEVERITIES else legacy
            rows.append({
                "epoch": epoch, "time": fmt_time(epoch), "source_ip": ip,
                "attack_type": atype,
                "detector": (r.get("detector") or "").strip().lower() or "unknown",
                "observed_value": obs, "threshold": thr,
                "window_sec": to_float(r.get("window_sec")),
                "ratio": ratio, "severity": sev,
            })
    except csv.Error:
        skipped += 1
    for i, row in enumerate(rows):
        row["id"] = i
    return {"rows": rows, "skipped": skipped, "error": None}


def load_alerts(path: str) -> dict:
    def compute():
        try:
            with open(path, encoding="utf-8", errors="replace", newline="") as f:
                return parse_alerts_text(f.read())
        except OSError:
            return {"rows": [], "skipped": 0, "error": None, "missing": True}
    return cached("alerts", [path], compute)


def cleared_marker(paths: Paths) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(paths.alerts)), "alerts_cleared_at")


def _read_marker(paths: Paths) -> dict:
    """{"at": epoch, "rows": n, "size": bytes}. Also reads the old bare-epoch format."""
    try:
        with open(cleared_marker(paths), encoding="utf-8") as f:
            text = f.read().strip()
    except OSError:
        return {"at": 0.0}
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return {"at": to_float(data.get("at")) or 0.0, "rows": data.get("rows"),
                    "size": data.get("size")}
    except ValueError:
        pass
    return {"at": to_float(text) or 0.0}


def get_cleared_at(paths: Paths) -> float:
    """Epoch of the last 'clear alerts' click, or 0."""
    return _read_marker(paths)["at"]


def set_cleared_at(paths: Paths, when: float) -> None:
    """Hide the alerts logged so far. alerts.csv itself is never modified, so the
    running IDS (which keeps the file open for appending) is not disturbed.

    The marker remembers how many alert rows the file holds right now, so everything
    appended afterwards shows up, whatever its packet timestamp says."""
    data = load_alerts(paths.alerts)
    try:
        size = os.path.getsize(paths.alerts)
    except OSError:
        size = 0
    tmp = cleared_marker(paths) + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"at": float(when), "rows": len(data["rows"]), "size": size}, f)
    os.replace(tmp, cleared_marker(paths))


def visible_alerts(paths: Paths) -> dict:
    data = load_alerts(paths.alerts)
    mk = _read_marker(paths)
    if not mk["at"]:
        return data
    try:
        size = os.path.getsize(paths.alerts)
    except OSError:
        size = 0
    if isinstance(mk.get("rows"), int) and isinstance(mk.get("size"), int) and size >= mk["size"]:
        rows = [r for r in data["rows"] if r["id"] >= mk["rows"]]   # appended after the clear
    else:   # old-format marker, or the log was replaced/truncated: fall back to time
        rows = [r for r in data["rows"] if r["epoch"] > mk["at"]]
    return dict(data, rows=rows)


def range_start(range_key: str, now: float) -> Optional[float]:
    secs = RANGES.get(range_key if range_key in RANGES else "1h")
    return None if secs is None else now - secs


def filter_alerts(rows, now, range_key="all", attack_type="", detector="", ip=""):
    start = range_start(range_key, now)
    ip = (ip or "").strip()
    out = []
    for r in rows:
        if start is not None and r["epoch"] < start:
            continue
        if attack_type and (type_group(r["attack_type"]) != "other" or attack_type != "other") \
                and r["attack_type"] != attack_type:
            continue
        if detector and r["detector"] != detector:
            continue
        if ip and ip not in r["source_ip"]:
            continue
        out.append(r)
    return out


SORT_KEYS = {
    "time": lambda r: r["epoch"],
    "source_ip": lambda r: tuple(int(p) if p.isdigit() else -1
                                 for p in r["source_ip"].split(".")),
    "attack_type": lambda r: r["attack_type"],
    "detector": lambda r: r["detector"],
    "severity": lambda r: (SEVERITY_ORDER[r["severity"]], r["ratio"] or 0),
    "observed": lambda r: -1 if r["observed_value"] is None else r["observed_value"],
}


def sort_alerts(rows, sort="time", order="desc"):
    key = SORT_KEYS.get(sort, SORT_KEYS["time"])
    # Ties (many alerts share a second) fall back to log order, so among equal
    # timestamps the alert written last is the newest and comes first.
    return sorted(rows, key=lambda r: (key(r), r["epoch"], r["id"]), reverse=(order != "asc"))


def paginate(rows, limit=DEFAULT_PAGE, offset=0):
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        limit = DEFAULT_PAGE
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        offset = 0
    limit = max(1, min(limit, MAX_PAGE))
    offset = max(0, offset)
    return rows[offset: offset + limit], limit, offset


def query_alerts(rows, now, args: dict) -> dict:
    """args keys: range, type, detector, ip, sort, order, limit, offset."""
    filtered = filter_alerts(rows, now, args.get("range", "all"), args.get("type", ""),
                             args.get("detector", ""), args.get("ip", ""))
    ordered = sort_alerts(filtered, args.get("sort", "time"), args.get("order", "desc"))
    page, limit, offset = paginate(ordered, args.get("limit", DEFAULT_PAGE),
                                   args.get("offset", 0))
    return {"total": len(ordered), "limit": limit, "offset": offset, "alerts": page,
            "latest_epoch": max((r["epoch"] for r in filtered), default=None),
            "latest_id": max((r["id"] for r in filtered), default=None)}


def export_csv(rows) -> str:
    """CSV text of the given alerts; neutralises spreadsheet formula injection."""
    def safe(v):
        s = "" if v is None else str(v)
        return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(lg.ALERT_FIELDS)
    for r in rows:
        w.writerow([safe(r["time"]), safe(r["source_ip"]), safe(r["attack_type"]),
                    safe(r["detector"]), safe(r["observed_value"]), safe(r["threshold"]),
                    safe(r["window_sec"]), safe(r["severity"])])
    return out.getvalue()


# ---------------------------------------------------------------------------
# Aggregations
# ---------------------------------------------------------------------------


def summary(rows, now, range_key="1h") -> dict:
    sel = filter_alerts(rows, now, range_key)
    by_type = Counter(r["attack_type"] for r in sel)
    by_ip = Counter(r["source_ip"] for r in sel)
    top = by_ip.most_common(1)
    last_min = sum(1 for r in rows if now - 60 <= r["epoch"] <= now)
    prev_min = sum(1 for r in rows if now - 120 <= r["epoch"] < now - 60)
    latest = max((r["epoch"] for r in rows), default=None)
    return {
        "range": range_key, "total": len(sel), "by_type": dict(by_type),
        "unique_sources": len(by_ip),
        "top_source": {"ip": top[0][0], "count": top[0][1]} if top else None,
        "last_minute": last_min, "previous_minute": prev_min,
        "by_detector": dict(Counter(r["detector"] for r in sel)),
        "latest_time": fmt_time(latest), "latest_epoch": latest,
    }


def choose_bucket(range_key: str, span: Optional[float]) -> int:
    """Automatic bucket size: about 30 buckets for fixed ranges, <= 48 for 'all'."""
    fixed = {"5m": 10, "15m": 30, "1h": 120}
    if range_key in fixed:
        return fixed[range_key]
    for step in BUCKET_STEPS:
        if (span or 0) / step <= 48:
            return step
    return BUCKET_STEPS[-1]


def timeline(rows, now, range_key="1h") -> dict:
    if range_key not in RANGES:
        range_key = "1h"
    start = range_start(range_key, now)
    if start is None:
        if not rows:
            return {"bucket_seconds": 60, "types": [], "buckets": []}
        start = min(r["epoch"] for r in rows)
    step = choose_bucket(range_key, now - start)
    first = int(start // step) * step
    last = int(now // step) * step
    counts = defaultdict(Counter)
    seen = set()
    for r in rows:
        if r["epoch"] < first or r["epoch"] > now:
            continue
        g = type_group(r["attack_type"])
        counts[int(r["epoch"] // step) * step][g] += 1
        seen.add(g)
    types = list(lg.ATTACK_TYPES) + (["other"] if "other" in seen else [])
    buckets = []
    for t in range(first, last + 1, step):
        c = counts.get(t, Counter())
        buckets.append({"t": t, "label": fmt_time(t),
                        "counts": {k: c.get(k, 0) for k in types}, "total": sum(c.values())})
    return {"bucket_seconds": step, "types": types, "buckets": buckets}


def sources(rows, now, range_key="1h", limit=5) -> dict:
    sel = filter_alerts(rows, now, range_key)
    agg: Dict[str, dict] = {}
    for r in sel:
        a = agg.setdefault(r["source_ip"], {"ip": r["source_ip"], "count": 0,
                                            "types": Counter(), "first": r["epoch"],
                                            "last": r["epoch"]})
        a["count"] += 1
        a["types"][r["attack_type"]] += 1
        a["first"], a["last"] = min(a["first"], r["epoch"]), max(a["last"], r["epoch"])
    limit = max(1, min(int(limit) if str(limit).isdigit() else 5, 50))
    top = sorted(agg.values(), key=lambda a: (-a["count"], a["ip"]))[:limit]
    return {"sources": [{"ip": a["ip"], "count": a["count"], "types": dict(a["types"]),
                         "first_seen": fmt_time(a["first"]), "last_seen": fmt_time(a["last"])}
                        for a in top], "total_sources": len(agg)}


def detectors(rows, now, range_key="all") -> dict:
    sel = filter_alerts(rows, now, range_key)
    counts: Dict[str, Counter] = defaultdict(Counter)
    ips = defaultdict(set)
    for r in sel:
        counts[r["detector"]][r["attack_type"]] += 1
        ips[r["detector"]].add(r["source_ip"])
    rule, ml = ips.get("rule", set()), ips.get("ml", set())
    return {
        "counts": {d: dict(c) for d, c in counts.items()},
        "totals": {d: sum(c.values()) for d, c in counts.items()},
        "both": sorted(rule & ml), "rule_only": sorted(rule - ml), "ml_only": sorted(ml - rule),
        "has_ml": "ml" in counts,
    }


# ---------------------------------------------------------------------------
# Thresholds, evaluation, tuning, traffic
# ---------------------------------------------------------------------------


def thresholds_info(path: str) -> dict:
    exists = os.path.exists(path)
    window, error = None, None
    try:
        values = lg.load_thresholds(path)
        if exists:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            window = data.get("window_sec") if isinstance(data, dict) else None
    except (OSError, ValueError, AttributeError):
        values, exists, error = dict(lg.DEFAULT_THRESHOLDS), False, "thresholds file unreadable"
    return {"thresholds": values, "window_sec": window,
            "source": "tuned" if exists else "defaults", "error": error}


def evaluation(alerts_path: str, labels_path: str) -> dict:
    def compute():
        if not os.path.exists(labels_path):
            return {"available": False, "reason": "no labels file", "runs": [], "summary": None}
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                runs = lg.evaluate_alerts(alerts_path, labels_path)
        except (ValueError, KeyError, OSError) as e:
            return {"available": False, "reason": f"labels file problem: {e}",
                    "runs": [], "summary": None}
        attack = [r for r in runs if r["label"] != "normal"]
        normal = [r for r in runs if r["label"] == "normal"]
        delays = [r["delay_sec"] for r in attack if r.get("detected") and r["delay_sec"] is not None]
        return {"available": True, "reason": None, "runs": runs, "summary": {
            "attack_runs": len(attack), "detected": sum(1 for r in attack if r["detected"]),
            "normal_runs": len(normal), "false_alarms": sum(r["false_alarms"] for r in normal),
            "median_delay_sec": statistics.median(delays) if delays else None}}
    return cached("evaluation", [alerts_path, labels_path], compute)


def _downsample(values, cap=200):
    if len(values) <= cap:
        return values
    step = len(values) / cap
    return [values[int(i * step)] for i in range(cap)]


def tuning(paths: Paths) -> dict:
    def compute():
        if not (os.path.exists(paths.metrics) and os.path.exists(paths.labels)):
            return {"available": False, "charts": [],
                    "reason": "needs tuning_metrics.csv and labels.csv"}
        try:
            labels = lg.load_labels(paths.labels)
            data = lg.load_labelled_metrics(paths.metrics, labels, 0)
        except (ValueError, KeyError, OSError) as e:
            return {"available": False, "charts": [], "reason": f"could not read: {e}"}
        thr = thresholds_info(paths.thresholds)
        charts = []
        for attack in lg.ATTACK_TYPES:
            metric = lg.ATTACK_METRIC[attack]
            groups = {"normal": [c[metric] for lb, c in data if lb == "normal"],
                      attack: [c[metric] for lb, c in data if lb == attack]}
            charts.append({"attack_type": attack, "counter": metric,
                           "threshold": thr["thresholds"][attack],
                           "counts": {k: len(v) for k, v in groups.items()},
                           "groups": {k: _downsample(v) for k, v in groups.items()}})
        return {"available": bool(data), "charts": charts, "window_sec": thr["window_sec"],
                "reason": None if data else "no metric rows fall inside the labelled runs"}
    return cached("tuning", [paths.metrics, paths.labels, paths.thresholds], compute)


def load_traffic(path: str) -> Optional[list]:
    """Rows of traffic_stats.csv, or None when the file does not exist."""
    if not os.path.exists(path):
        return None

    def compute():
        text = ""
        try:
            with open(path, encoding="utf-8", errors="replace", newline="") as f:
                text = f.read()
        except OSError:
            return []
        if text and not text.endswith("\n"):
            text = text[: text.rfind("\n") + 1]
        out = []
        for r in csv.DictReader(io.StringIO(text)):
            if None in r or any(v is None for v in r.values()):
                continue
            t = parse_time(r.get("timestamp"))
            if t is None:
                t = to_float(r.get("timestamp"))
            vals = {k: to_float(r.get(k)) for k in
                    ("packets", "bytes", "tcp", "udp", "icmp", "active_sources")}
            if t is None or vals["packets"] is None or vals["bytes"] is None:
                continue
            out.append({"epoch": t, **{k: (v or 0) for k, v in vals.items()}})
        return sorted(out, key=lambda r: r["epoch"])
    return cached("traffic", [path], compute)


def traffic(rows: Optional[list], now: float, range_key="1h") -> dict:
    if rows is None:
        return {"available": False, "series": [], "mix": None}
    start = range_start(range_key, now)
    sel = [r for r in rows if start is None or r["epoch"] >= start]
    gaps = [b["epoch"] - a["epoch"] for a, b in zip(sel, sel[1:]) if b["epoch"] > a["epoch"]]
    interval = statistics.median(gaps) if gaps else 1.0
    series = [{"t": r["epoch"], "label": fmt_time(r["epoch"]),
               "packets_per_sec": r["packets"] / interval, "bytes_per_sec": r["bytes"] / interval,
               "active_sources": r["active_sources"]} for r in _downsample(sel, 300)]
    tot = {k: sum(r[k] for r in sel) for k in ("tcp", "udp", "icmp")}
    s = sum(tot.values())
    mix = {k: (v / s * 100 if s else 0) for k, v in tot.items()}
    return {"available": True, "interval_sec": interval, "series": series, "mix": mix,
            "empty": not sel}


# ---------------------------------------------------------------------------
# ML model comparison (static results from the model-selection study)
# ---------------------------------------------------------------------------

MODEL_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "model_comparison.json")


def model_comparison(path: str = MODEL_FILE) -> dict:
    """Comparison results for the ML models. Read-only; unreadable file -> available False."""
    def compute():
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            models = data["models"]
            ids = {m["id"] for m in models}
            if data["selected"] not in ids:
                raise ValueError("selected model is not in the list")
            live = [m for m in models if m["features"] == "live16"]
            top = max(m["test_accuracy"] for m in live)
            data["best_test_accuracy"] = {"value": top,
                                          "models": [m["id"] for m in live if m["test_accuracy"] == top]}
            data["available"] = True
            return data
        except (OSError, ValueError, KeyError, TypeError) as e:
            return {"available": False, "reason": f"model results unreadable: {e}"}
    return cached("models", [path], compute)


SWEEP_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "threshold_sweep.json")


def threshold_sweep(path: str = SWEEP_FILE) -> dict:
    """Decision-threshold tradeoff curve (actual_ml/threshold_sweep.py). Read-only;
    unreadable/missing file -> available False. Never changes the running detector."""
    def compute():
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            if not data.get("points"):
                raise ValueError("no threshold points in file")
            data["available"] = True
            return data
        except (OSError, ValueError, KeyError, TypeError) as e:
            return {"available": False, "reason": f"threshold sweep unreadable: {e}"}
    return cached("threshold_sweep", [path], compute)


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


def health(paths: Paths, now: float, demo: bool, refresh: float) -> dict:
    data = visible_alerts(paths)
    try:
        st = os.stat(paths.alerts)
        updated, size = st.st_mtime, st.st_size
    except OSError:
        updated, size = None, 0
    stats_updated = None
    if os.path.exists(paths.stats):
        try:
            stats_updated = os.stat(paths.stats).st_mtime
        except OSError:
            pass
    freshest = max([t for t in (updated, stats_updated) if t is not None], default=None)
    latest = max((r["epoch"] for r in data["rows"]), default=None)
    state = "demo" if demo else ("live" if freshest and now - freshest <= 120 else "idle")
    th = thresholds_info(paths.thresholds)
    return {
        "state": state, "demo": demo, "file_found": updated is not None,
        "file_empty": size == 0 or not data["rows"], "alert_rows": len(data["rows"]),
        "skipped_rows": data["skipped"], "error": data.get("error"),
        "last_alert_time": fmt_time(latest), "last_update_epoch": freshest,
        "last_update_time": fmt_time(freshest), "server_time": now,
        "window_sec": th["window_sec"], "thresholds_source": th["source"],
        "has_traffic": os.path.exists(paths.stats), "refresh_seconds": refresh,
    }
