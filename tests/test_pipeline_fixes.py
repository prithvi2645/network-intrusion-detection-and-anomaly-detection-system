"""Regression tests for classification, severity and the alert pipeline."""
import csv

from alerts import logger as lg
from dashboard import services as sv
from rules import RuleBasedDetector
from tests.helpers import pkt

LO = "127.0.0.1"


def run(det, pkts):
    out = []
    for p in pkts:
        out += det.process_record(p)
    return out


def loopback_flood(n=400, rate=200):
    """SYN flood on loopback: every SYN is answered by SYN/ACK from the SAME source IP,
    whose destination port is the attacker's random source port."""
    for i in range(n):
        s = 20000 + i
        yield pkt(i / rate, src=LO, dst=LO, sport=s, dport=80, flags="S")
        yield pkt(i / rate + 1e-4, src=LO, dst=LO, sport=80, dport=s, flags="SA")
        yield pkt(i / rate + 2e-4, src=LO, dst=LO, sport=s, dport=80, flags="R")


def test_syn_flood_replies_do_not_look_like_a_port_scan():
    alerts = run(RuleBasedDetector(10), loopback_flood())
    assert [a["attack_type"] for a in alerts] == ["syn_flood"]


def test_port_scan_replies_and_no_syn_flood():
    pk = []
    for i in range(60):
        pk.append(pkt(i / 30, src=LO, dst=LO, sport=41000, dport=1000 + i, flags="S"))
        pk.append(pkt(i / 30 + 1e-4, src=LO, dst=LO, sport=1000 + i, dport=41000, flags="RA"))
    assert [a["attack_type"] for a in run(RuleBasedDetector(10), pk)] == ["port_scan"]


def test_icmp_flood_not_port_scan_and_replies_ignored():
    pk = []
    for i in range(200):
        pk.append(pkt(i / 100, src=LO, dst=LO, proto="ICMP", icmp_type=8))
        pk.append(pkt(i / 100 + 1e-4, src=LO, dst=LO, proto="ICMP", icmp_type=0))
    assert [a["attack_type"] for a in run(RuleBasedDetector(10), pk)] == ["icmp_flood"]
    assert run(RuleBasedDetector(10), [pkt(i / 100, proto="ICMP", icmp_type=0) for i in range(300)]) == []


def test_independent_rules_both_fire_for_one_source():
    scan = [pkt(i * 0.01, dport=1000 + i, flags="S") for i in range(60)]
    flood = [pkt(1 + i * 0.005, dport=80, sport=30000 + i, flags="S") for i in range(150)]
    types = {a["attack_type"] for a in run(RuleBasedDetector(10), scan + flood)}
    assert types == {"port_scan", "syn_flood"}


def test_normal_tcp_is_not_a_syn_flood():
    assert run(RuleBasedDetector(10), [pkt(i * 0.01, flags="PA") for i in range(500)]) == []
    assert run(RuleBasedDetector(10), [pkt(i * 0.01, flags="A") for i in range(500)]) == []


def test_stale_state_expires():
    det = RuleBasedDetector(10)
    run(det, [pkt(i * 0.01, dport=1000 + i, flags="S") for i in range(15)])
    run(det, [pkt(60 + i * 0.01, dport=2000 + i, flags="S") for i in range(15)])  # 15 + 15 would be 30
    assert det.tracker.get_stats("10.0.0.1")["scan_distinct_ports"] == 15


def test_severity_scales_with_intensity():
    slow = run(RuleBasedDetector(10), [pkt(i * 0.3, dport=1000 + i, flags="S") for i in range(25)])
    fast = run(RuleBasedDetector(10), [pkt(i * 0.0005, proto="ICMP", icmp_type=8) for i in range(200)])
    mid = run(RuleBasedDetector(10), [pkt(i * 0.01, flags="S") for i in range(150)])
    assert slow[0]["severity"] == "Low"
    assert mid[0]["severity"] == "Medium"
    assert fast[0]["severity"] == "Critical"
    assert lg.compute_severity(None, 50, 10, 1) == (None, None)
    assert [lg.severity_from_score(x) for x in (1, 5, 25, 100)] == ["Low", "Medium", "High", "Critical"]
    assert lg.ml_severity(0.5001, 0.5) == "Low" and lg.ml_severity(1.0, 0.5) == "High"


def test_logger_writes_severity_and_migrates_legacy_file(tmp_path):
    path = tmp_path / "alerts.csv"
    with open(path, "w", newline="") as f:
        f.write(",".join(lg.LEGACY_ALERT_FIELDS) + "\n")
        f.write("2025-01-01 10:00:00,1.2.3.4,port_scan,rule,400,20,10\n")
        f.write("2025-01-01 10:00:05,1.2.3.4,port_scan,ml,,,\n")
    with lg.AlertLogger(str(path), cooldown_sec=0, echo=False) as log:
        log.log_alert("5.6.7.8", "syn_flood", "rule", 300, 100, 10, severity="High")
        try:
            log.log_alert("5.6.7.8", "syn_flood", "rule", 1, 1, 10, severity="Nope")
            raise AssertionError("bad severity accepted")
        except ValueError:
            pass
    rows = list(csv.DictReader(open(path)))
    assert [r["severity"] for r in rows] == ["Medium", "", "High"]   # 400/20 = 20x -> legacy fallback


def _alerts_file(tmp_path, rows):
    path = tmp_path / "alerts.csv"
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(lg.ALERT_FIELDS)
        w.writerows(rows)
    return sv.Paths(alerts=str(path), thresholds=str(tmp_path / "t.json"), labels=str(tmp_path / "l.csv"),
                    metrics=str(tmp_path / "m.csv"), stats=str(tmp_path / "s.csv"))


def test_dashboard_newest_first_stored_severity_and_no_stale_cache(tmp_path):
    paths = _alerts_file(tmp_path, [["2025-01-01 10:00:00", "1.1.1.1", "port_scan", "rule", 30, 20, 10, "Critical"],
                                    ["2025-01-01 10:00:00", "2.2.2.2", "syn_flood", "ml", "", "", "", "Medium"]])
    rows = sv.visible_alerts(paths)["rows"]
    ordered = sv.sort_alerts(rows)
    assert [r["source_ip"] for r in ordered] == ["2.2.2.2", "1.1.1.1"]      # tie -> written last first
    assert ordered[1]["severity"] == "Critical" and ordered[0]["severity"] == "Medium"
    with open(paths.alerts, "a", newline="") as f:
        csv.writer(f).writerow(["2025-01-01 10:00:09", "3.3.3.3", "icmp_flood", "rule", 60, 50, 10, "Low"])
    again = sv.sort_alerts(sv.visible_alerts(paths)["rows"])
    assert again[0]["source_ip"] == "3.3.3.3" and len(again) == 3


def test_clear_hides_old_rows_but_shows_later_rows_even_with_old_timestamps(tmp_path):
    paths = _alerts_file(tmp_path, [["2025-01-01 10:00:00", "1.1.1.1", "port_scan", "rule", 30, 20, 10, "Low"]])
    sv.set_cleared_at(paths, 4102444800.0)             # a "now" far later than any packet time
    assert sv.visible_alerts(paths)["rows"] == []
    with open(paths.alerts, "a", newline="") as f:     # replayed/ML alert carrying an old packet time
        csv.writer(f).writerow(["2025-01-01 10:00:20", "9.9.9.9", "icmp_flood", "ml", "", "", "", "High"])
    assert [r["source_ip"] for r in sv.visible_alerts(paths)["rows"]] == ["9.9.9.9"]


def test_export_matches_filter_and_has_severity_column(tmp_path):
    paths = _alerts_file(tmp_path, [["2025-01-01 10:00:00", "1.1.1.1", "port_scan", "rule", 30, 20, 10, "High"],
                                    ["2025-01-01 10:00:01", "2.2.2.2", "syn_flood", "rule", 300, 100, 10, "Medium"]])
    rows = sv.visible_alerts(paths)["rows"]
    out = list(csv.reader(sv.export_csv(sv.filter_alerts(rows, 4102444800.0, "all", "syn_flood")).splitlines()))
    assert out[0] == lg.ALERT_FIELDS and len(out) == 2 and out[1][-1] == "Medium" and out[1][2] == "syn_flood"
