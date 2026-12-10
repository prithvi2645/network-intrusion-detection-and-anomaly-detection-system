from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.utils import wrpcap

from capture.sniffer import read_pcap


def test_read_pcap_parses_fields(tmp_path):
    # explicit MACs: otherwise scapy resolves them on the network (needs Npcap on Windows)
    def eth():
        return Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:02")

    pkts = [
        eth() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="S"),
        eth() / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=1234, flags="SA"),
        eth() / IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=5000, dport=53) / b"hi",
        eth() / IP(src="10.0.0.1", dst="10.0.0.2") / ICMP(type=8),
        eth() / ARP(),                                   # skipped: not IP
        eth() / IPv6() / TCP(),                          # skipped: IPv6
    ]
    for i, p in enumerate(pkts):
        p.time = 100.0 + i
    path = tmp_path / "t.pcap"
    wrpcap(str(path), pkts)

    recs = list(read_pcap(str(path)))
    assert len(recs) == 4
    syn, synack, udp, icmp = recs
    assert (syn.proto, syn.src_port, syn.dst_port, syn.tcp_flags) == ("TCP", 1234, 80, "S")
    assert synack.tcp_flags == "SA" and synack.src_ip == "10.0.0.2"
    assert (udp.proto, udp.dst_port, udp.tcp_flags) == ("UDP", 53, "")
    assert udp.length == 20 + 8 + 2
    assert (icmp.proto, icmp.icmp_type, icmp.src_port) == ("ICMP", 8, None)
    assert [r.timestamp for r in recs] == sorted(r.timestamp for r in recs)
    assert abs(syn.timestamp - 100.0) < 1e-3


def test_cli_offline_in_clean_process(tmp_path):
    """Regression: the CLI must decode Ethernet frames without the test importing scapy layers."""
    import subprocess
    import sys
    path = tmp_path / "c.pcap"
    p = Ether(dst="00:00:00:00:00:02", src="00:00:00:00:00:01") / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1, dport=80, flags="S")
    wrpcap(str(path), [p])
    root = __import__("pathlib").Path(__file__).resolve().parent.parent
    out = subprocess.run([sys.executable, "-m", "capture.sniffer", "--pcap-in", str(path), "--print"],
                         cwd=root, capture_output=True, text=True)
    assert out.returncode == 0
    assert "10.0.0.1:1 -> 10.0.0.2:80" in out.stdout and "flags=S" in out.stdout
    assert "Summary: 1 packets" in out.stdout
