"""KDD feature derivation and the ML detector (model tests skip without ML deps)."""
import pytest

from capture.flow_tracker import FlowTracker
from capture.kdd_features import KddFeatureExtractor
from tests.helpers import pkt


def _flows(packets):
    done = []
    ft = FlowTracker()
    ft.on_expire(done.append)
    for p in packets:
        ft.update(p)
    ft.flush()
    return done


def _session(t, sport=40000, dport=80):
    c, s = "10.0.0.5", "10.0.0.1"
    seq = [(c, s, sport, dport, "S", 60), (s, c, dport, sport, "SA", 60),
           (c, s, sport, dport, "A", 52), (c, s, sport, dport, "PA", 400),
           (s, c, dport, sport, "PA", 1400), (c, s, sport, dport, "FA", 52),
           (s, c, dport, sport, "FA", 52), (c, s, sport, dport, "A", 52)]
    return [pkt(t + k * .02, src=a, dst=b, sport=x, dport=y, flags=f, length=n)
            for k, (a, b, x, y, f, n) in enumerate(seq)]


def test_clean_session_is_sf_http_with_payload_bytes():
    row = KddFeatureExtractor().features(_flows(_session(0))[0])
    assert (row["protocol_type"], row["service"], row["flag"]) == ("tcp", "http", "SF")
    assert row["src_bytes"] == (60 + 52 + 400 + 52) - 4 * 40
    assert row["count"] == 1 and row["serror_rate"] == 0.0


def test_unanswered_syn_is_s0_and_rejected_syn_is_rej():
    s0 = _flows([pkt(0, flags="S", length=60)])[0]
    rej = _flows([pkt(0, flags="S", length=60),
                  pkt(.01, src="10.0.0.2", dst="10.0.0.1", sport=80, dport=40000, flags="RA")])[0]
    ex = KddFeatureExtractor()
    assert ex.features(s0)["flag"] == "S0"
    assert ex.features(rej)["flag"] == "REJ"


def test_syn_flood_window_features():
    ex = KddFeatureExtractor()
    last = None
    for i, f in enumerate(_flows([pkt(i * .005, sport=1024 + i, flags="S", length=60)
                                  for i in range(200)])):
        last = ex.features(f)
    assert last["count"] >= 150 and last["serror_rate"] == 1.0
    assert last["same_srv_rate"] == 1.0 and last["srv_diff_host_rate"] == 0.0


def test_icmp_and_unknown_protocols():
    icmp = _flows([pkt(0, proto="ICMP", icmp_type=8, length=28)])[0]
    row = KddFeatureExtractor().features(icmp)
    assert (row["protocol_type"], row["service"], row["flag"]) == ("icmp", "eco_i", "SF")
    assert KddFeatureExtractor().features(_flows([pkt(0, proto="OTHER")])[0]) is None


@pytest.fixture(scope="module")
def detector():
    pytest.importorskip("xgboost")
    pytest.importorskip("sklearn")
    from ml_detector import MLDetector
    return MLDetector


def _run(det, packets):
    out = []
    for p in packets:
        out += det.process_record(p)
    return out + det.flush()


def test_normal_http_traffic_raises_no_alert(detector):
    pk = [p for i in range(40) for p in _session(i * 1.0, sport=40000 + i)]
    assert _run(detector(), pk) == []


def test_syn_flood_and_ping_flood_are_flagged(detector):
    syn = _run(detector(), [pkt(i * .005, src="10.0.0.66", sport=1024 + i, flags="S", length=60)
                            for i in range(400)])
    assert syn and all(a["detector"] == "ml" and a["source_ip"] == "10.0.0.66" for a in syn)
    ping = _run(detector(), [pkt(i * .01, src="10.0.0.88", proto="ICMP", icmp_type=8, length=28)
                             for i in range(200)])
    assert any(a["attack_type"] == "icmp_flood" for a in ping)


def test_alert_uses_shared_format(detector):
    a = _run(detector(), [pkt(i * .005, sport=1024 + i, flags="S", length=60)
                          for i in range(400)])[0]
    assert {"timestamp", "source_ip", "attack_type", "detector"} <= set(a)


def test_rule_engine_corroboration_rescues_a_borderline_call(detector):
    """A flow the multiclass model calls "normal" but the binary model is only
    moderately sure about (0.5 <= prob < 0.9) is normally dropped. If the rule
    engine's live window for that source independently matches an attack right
    now, main.py's `corroborate` hook should rescue and correctly name it."""
    import numpy as np

    class BorderlineBinary:
        def predict_proba(self, df):
            return np.tile([0.3, 0.7], (len(df), 1))

    class DisagreeingMulticlass:
        def predict(self, df):
            return ["normal"] * len(df)

    packets = [pkt(i * .005, src="10.0.0.77", sport=1024 + i, flags="S", length=60)
               for i in range(5)]

    rescued = detector(corroborate=lambda ip: "port_scan" if ip == "10.0.0.77" else None)
    rescued.binary, rescued.multiclass = BorderlineBinary(), DisagreeingMulticlass()
    alerts = _run(rescued, packets)
    assert alerts and alerts[0]["attack_type"] == "port_scan" and alerts[0]["corroborated"] is True

    dropped = detector()  # no corroborate hook: same borderline call stays dropped
    dropped.binary, dropped.multiclass = BorderlineBinary(), DisagreeingMulticlass()
    assert _run(dropped, packets) == []


def test_running_detector_picks_up_a_saved_threshold(detector, tmp_path):
    from ml_detector import save_threshold

    path = str(tmp_path / "ml_threshold.json")
    det = detector(threshold_path=path)
    assert det.prob_threshold == 0.5            # no file yet: default
    save_threshold(path, 0.1)                   # changed while the detector is running
    _run(det, [pkt(i * .005, sport=1024 + i, flags="S", length=60) for i in range(5)])
    assert det.prob_threshold == 0.1
