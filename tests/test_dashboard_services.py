import json
import os
import time

import pytest

from dashboard import services as sv
from dashboard.app import create_app
from dashboard.demo_data import generate

HDR = "timestamp,source_ip,attack_type,detector,observed_value,threshold,window_sec\n"
NOW = time.mktime((2025, 1, 1, 12, 0, 0, 0, 0, -1))


def ts(off):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(NOW + off))


def line(off, ip="10.0.0.1", t="port_scan", d="rule", o="500", th="10", w="5"):
    return f"{ts(off)},{ip},{t},{d},{o},{th},{w}\n"


def rows_of(text):
    return sv.parse_alerts_text(text)["rows"]


# ---- parsing ---------------------------------------------------------------
def test_parse_blank_fields_and_ml():
    r = rows_of(HDR + line(-5, d="ml", o="", th="", w=""))[0]
    assert r["observed_value"] is None and r["severity"] == "Unrated" and r["ratio"] is None


def test_partial_last_row_skipped():
    text = HDR + line(-5) + ts(-3) + ",10.0.0.2,port_sc"   # no trailing newline
    assert len(rows_of(text)) == 1


def test_malformed_rows_skipped():
    text = HDR + line(-5) + "garbage\n" + "not-a-time,1.1.1.1,port_scan,rule,1,1,1\n" + line(-4)
    p = sv.parse_alerts_text(text)
    assert len(p["rows"]) == 2 and p["skipped"] == 2


def test_empty_and_header_only_and_bad_header():
    assert rows_of("") == [] and rows_of(HDR) == []
    assert sv.parse_alerts_text("a,b\n1,2\n")["error"]


def test_missing_file(tmp_path):
    assert sv.load_alerts(str(tmp_path / "nope.csv"))["rows"] == []


# ---- severity --------------------------------------------------------------
@pytest.mark.parametrize("o,t,exp", [(500, 50, "High"), (100, 50, "Low"), (150, 50, "Medium"),
                                     (49, 50, "Low"), (None, 50, "Unrated"), (5, None, "Unrated"),
                                     (5, 0, "Unrated")])
def test_severity(o, t, exp):
    assert sv.severity(o, t)[0] == exp


def test_severity_boundaries():
    assert sv.severity(30, 10)[0] == "Medium" and sv.severity(100, 10)[0] == "High"


# ---- filter / sort / paginate ---------------------------------------------
def sample():
    return rows_of(HDR + line(-100, "10.0.0.1", "port_scan") + line(-50, "10.0.0.22", "syn_flood")
                   + line(-10, "10.0.0.2", "icmp_flood", "ml", "", "") + line(-5, "10.0.0.2", "weird", "ml", "", ""))


def test_filters():
    r = sample()
    assert len(sv.filter_alerts(r, NOW, "all", ip=" 10.0.0.2 ")) == 3   # partial match, spaces trimmed
    assert len(sv.filter_alerts(r, NOW, "all", ip="0.22")) == 1
    assert len(sv.filter_alerts(r, NOW, "all", detector="ml")) == 2
    assert len(sv.filter_alerts(r, NOW, "5m")) == 4 and len(sv.filter_alerts(r, NOW - 0, "5m")) == 4
    assert len(sv.filter_alerts(r, NOW + 400, "5m")) == 0
    assert [x["attack_type"] for x in sv.filter_alerts(r, NOW, "all", attack_type="other")] == ["weird"]
    assert len(sv.filter_alerts(r, NOW, "all", attack_type="syn_flood")) == 1


def test_sort_and_paginate():
    r = sample()
    assert sv.sort_alerts(r, "time", "desc")[0]["attack_type"] == "weird"
    assert sv.sort_alerts(r, "time", "asc")[0]["attack_type"] == "port_scan"
    assert sv.sort_alerts(r, "severity", "desc")[0]["severity"] == "High"
    assert sv.sort_alerts(r, "source_ip", "asc")[0]["source_ip"] == "10.0.0.1"
    page, limit, off = sv.paginate(list(range(300)), 999, -4)
    assert limit == 100 and off == 0 and len(page) == 100
    assert sv.paginate(list(range(30)), "x", "y")[1] == 25
    assert len(sv.paginate(list(range(30)), 25, 25)[0]) == 5


# ---- timeline --------------------------------------------------------------
def test_timeline_zero_fill():
    r = rows_of(HDR + line(-290) + line(-5, t="syn_flood"))
    tl = sv.timeline(r, NOW, "5m")
    assert tl["bucket_seconds"] == 10 and len(tl["buckets"]) >= 30
    assert sum(b["total"] for b in tl["buckets"]) == 2
    assert sum(1 for b in tl["buckets"] if b["total"] == 0) >= 28
    assert tl["types"][:3] == ["port_scan", "syn_flood", "icmp_flood"]


def test_timeline_all_and_empty():
    assert sv.timeline([], NOW, "all")["buckets"] == []
    r = rows_of(HDR + line(-7200))
    tl = sv.timeline(r, NOW, "all")
    assert tl["bucket_seconds"] >= 300 and len(tl["buckets"]) <= 50


def test_unknown_type_grouped_in_timeline():
    assert "other" in sv.timeline(sample(), NOW, "5m")["types"]


# ---- summary / sources / detectors ----------------------------------------
def test_summary_minutes():
    r = rows_of(HDR + line(-30) + line(-40) + line(-90, "10.0.0.9") + line(-130))
    s = sv.summary(r, NOW, "1h")
    assert s["total"] == 4 and s["last_minute"] == 2 and s["previous_minute"] == 1
    assert s["unique_sources"] == 2 and s["top_source"] == {"ip": "10.0.0.1", "count": 3}


def test_empty_summary():
    s = sv.summary([], NOW)
    assert s["total"] == 0 and s["top_source"] is None and s["latest_time"] is None


def test_sources():
    s = sv.sources(sample(), NOW, "all", 2)
    assert len(s["sources"]) == 2 and s["total_sources"] == 3
    assert s["sources"][0]["ip"] == "10.0.0.2" and s["sources"][0]["count"] == 2


def test_detector_sets():
    r = rows_of(HDR + line(-9, "1.1.1.1", d="rule") + line(-8, "1.1.1.1", d="ml", o="", th="")
                + line(-7, "2.2.2.2", d="rule") + line(-6, "3.3.3.3", d="ml", o="", th=""))
    d = sv.detectors(r, NOW)
    assert d["both"] == ["1.1.1.1"] and d["rule_only"] == ["2.2.2.2"] and d["ml_only"] == ["3.3.3.3"]
    assert d["has_ml"] and not sv.detectors(rows_of(HDR + line(-1)), NOW)["has_ml"]


# ---- export ----------------------------------------------------------------
def test_export_reflects_filters_and_escapes():
    r = rows_of(HDR + line(-9, "1.1.1.1", t="syn_flood") + line(-8, "2.2.2.2", t="=cmd()"))
    out = sv.export_csv(sv.filter_alerts(r, NOW, "all", attack_type="syn_flood"))
    assert "1.1.1.1" in out and "2.2.2.2" not in out
    assert "'=cmd()" in sv.export_csv(r)


# ---- files: thresholds / evaluation / traffic via demo data ----------------
@pytest.fixture
def demo(tmp_path):
    return generate(str(tmp_path))


def test_thresholds_defaults_and_tuned(tmp_path, demo):
    t = sv.thresholds_info(str(tmp_path / "missing.json"))
    assert t["source"] == "defaults" and t["window_sec"] is None
    t = sv.thresholds_info(demo.thresholds)
    assert t["source"] == "tuned" and t["window_sec"] == 5 and t["thresholds"]["syn_flood"] == 50
    bad = tmp_path / "bad.json"; bad.write_text("{nope")
    assert sv.thresholds_info(str(bad))["source"] == "defaults"


def test_evaluation_summary(demo):
    e = sv.evaluation(demo.alerts, demo.labels)
    s = e["summary"]
    assert e["available"] and s["attack_runs"] == 4 and s["detected"] == 3
    assert s["false_alarms"] == 1 and s["median_delay_sec"] is not None
    assert any(r["label"] != "normal" and not r["detected"] for r in e["runs"])


def test_evaluation_no_labels(tmp_path):
    assert sv.evaluation(str(tmp_path / "a.csv"), str(tmp_path / "l.csv"))["available"] is False


def test_tuning_and_traffic(demo):
    t = sv.tuning(demo)
    assert t["available"] and len(t["charts"]) == 3
    assert t["charts"][0]["threshold"] == 10
    tr = sv.traffic(sv.load_traffic(demo.stats), time.time(), "1h")
    assert tr["available"] and tr["series"] and abs(sum(tr["mix"].values()) - 100) < 1e-6
    assert sv.traffic(sv.load_traffic(demo.stats + ".none"), time.time())["available"] is False


# ---- endpoints -------------------------------------------------------------
ENDPOINTS = ["/api/health", "/api/summary", "/api/timeline", "/api/alerts", "/api/sources",
             "/api/detectors", "/api/thresholds", "/api/evaluation", "/api/traffic",
             "/api/tuning", "/", "/alerts"]


def test_endpoints_on_empty_data(tmp_path):
    p = sv.Paths(*(str(tmp_path / n) for n in ("a.csv", "t.json", "l.csv", "m.csv", "s.csv")))
    c = create_app(p).test_client()
    for url in ENDPOINTS:
        r = c.get(url)
        assert r.status_code == 200, url
        if url.startswith("/api"):
            json.loads(r.data)
    assert c.get("/export/alerts.csv").status_code == 200
    assert c.get("/api/health").get_json()["file_found"] is False


def test_endpoints_with_demo_and_security_headers(demo):
    c = create_app(demo, demo=True).test_client()
    r = c.get("/api/alerts?limit=5&type=port_scan&sort=severity")
    j = r.get_json()
    assert len(j["alerts"]) == 5 and j["total"] > 5
    assert "script-src 'self'" in r.headers["Content-Security-Policy"]
    page = c.get("/").get_data(as_text=True)
    assert "DEMO DATA" in page and "<script>" not in page
    csv_text = c.get("/export/alerts.csv?detector=ml").get_data(as_text=True)
    assert csv_text.count("\n") == 5      # header + 4 ml alerts
    assert c.get("/api/health").get_json()["state"] == "demo"


def test_demo_never_writes_real_log(demo):
    assert os.path.dirname(demo.alerts) != os.path.dirname(sv.Paths().alerts)


def test_clear_alerts_hides_but_keeps_log(demo):
    c = create_app(demo, demo=True).test_client()
    before = open(demo.alerts, "rb").read()
    assert c.get("/api/alerts?limit=5").get_json()["total"] > 0
    assert c.post("/api/alerts/clear").status_code == 403          # needs the custom header
    assert c.get("/api/alerts?limit=5").get_json()["total"] > 0
    assert c.post("/api/alerts/clear", headers={"X-IDS-Action": "clear-alerts"}).status_code == 200
    assert c.get("/api/alerts?limit=5").get_json()["total"] == 0
    assert open(demo.alerts, "rb").read() == before                  # log untouched


def test_ml_threshold_can_be_changed(demo):
    c = create_app(demo, demo=True).test_client()
    ok = {"X-IDS-Action": "set-ml-threshold"}
    assert c.get("/api/ml-threshold").get_json()["threshold"] == 0.5
    assert c.post("/api/ml-threshold", json={"threshold": 0.1}).status_code == 403
    for bad in (0, 1, -0.2, "0.1", True, None):
        assert c.post("/api/ml-threshold", json={"threshold": bad}, headers=ok).status_code == 400
    assert c.post("/api/ml-threshold", json={"threshold": 0.1}, headers=ok).status_code == 200
    assert c.get("/api/ml-threshold").get_json()["threshold"] == 0.1
