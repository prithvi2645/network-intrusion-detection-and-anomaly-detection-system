"""Per-source sliding-window counters and bidirectional flow features.

IMPORTANT: every time calculation here uses PACKET timestamps (record.timestamp),
never the wall clock. Replaying the same pcap therefore always gives identical
results.

Pure analysis: nothing in this module touches the network.
"""
from __future__ import annotations

import csv
import threading
from collections import Counter, deque
from dataclasses import dataclass
from typing import Callable, Deque, Dict, Iterable, List, Optional, Tuple

from capture.packet_record import PacketRecord
from config import DEFAULT_CONFIG

# ---------------------------------------------------------------------------
# A) Sliding window per source IP
# ---------------------------------------------------------------------------

STAT_KEYS = (
    "packet_count", "byte_count", "packets_per_sec", "distinct_dst_ports",
    "distinct_dst_ips", "syn_count", "synack_count", "ack_count", "rst_count",
    "icmp_echo_request_count", "udp_count",
    # Protocol-aware detector features (see _SourceState):
    "scan_distinct_ports",   # most distinct ports PROBED on any one target host
    "syn_top_target_count",  # most pure SYNs sent to any one (host, port)
    "window_span",           # seconds between oldest and newest event in the window
)


def _empty_stats() -> Dict[str, float]:
    return {k: 0 for k in STAT_KEYS} | {"packets_per_sec": 0.0, "window_span": 0.0}


class _SourceState:
    """Events of one source inside the window, plus incrementally kept counters."""

    __slots__ = ("events", "bytes", "ports", "ips", "syn", "synack", "ack",
                 "rst", "echo", "udp", "probes", "syn_targets")

    def __init__(self) -> None:
        # event = (ts, dst_ip, dst_port, length, syn, synack, ack, rst, echo, udp, probe)
        self.events: Deque[tuple] = deque()
        self.bytes = 0
        self.ports: Counter = Counter()
        self.ips: Counter = Counter()
        # Ports PROBED per target host. Only packets that open or probe a connection
        # count (TCP without ACK/RST, i.e. SYN/FIN/NULL/Xmas scans, and UDP) -- never
        # replies such as RST/ACK or SYN/ACK. On loopback or a gateway the target's
        # replies carry the SAME source IP, and a reply's destination port is the
        # attacker's random source port, so counting replies made every SYN flood look
        # like a port scan.
        self.probes: Dict[str, Counter] = {}
        # Pure SYNs per (target host, port): a flood hammers one service, a scan does not.
        self.syn_targets: Counter = Counter()
        self.syn = self.synack = self.ack = self.rst = self.echo = self.udp = 0

    def add(self, r: PacketRecord) -> None:
        f = r.tcp_flags if r.proto == "TCP" else ""
        syn = int("S" in f and "A" not in f)      # pure SYN (connection attempt)
        synack = int(f == "SA")                   # SYN/ACK (reply to a SYN)
        ack = int("A" in f)                       # any packet with ACK set
        rst = int("R" in f)
        echo = int(r.proto == "ICMP" and r.icmp_type == 8)
        udp = int(r.proto == "UDP")
        probe = int(r.dst_port is not None and (
            r.proto == "UDP" or (r.proto == "TCP" and "A" not in f and "R" not in f)))
        self.events.append((r.timestamp, r.dst_ip, r.dst_port, r.length,
                            syn, synack, ack, rst, echo, udp, probe))
        if probe:
            self.probes.setdefault(r.dst_ip, Counter())[r.dst_port] += 1
        if syn and r.dst_port is not None:
            self.syn_targets[(r.dst_ip, r.dst_port)] += 1
        self.bytes += r.length
        self.ips[r.dst_ip] += 1
        if r.dst_port is not None:
            self.ports[r.dst_port] += 1
        self.syn += syn; self.synack += synack; self.ack += ack
        self.rst += rst; self.echo += echo; self.udp += udp

    def expire(self, cutoff: float) -> None:
        """Drop events with timestamp <= cutoff (oldest first)."""
        ev = self.events
        while ev and ev[0][0] <= cutoff:
            _, dip, dport, length, syn, synack, ack, rst, echo, udp, probe = ev.popleft()
            self.bytes -= length
            if probe:
                c = self.probes[dip]
                c[dport] -= 1
                if c[dport] <= 0:
                    del c[dport]
                if not c:
                    del self.probes[dip]
            if syn and dport is not None:
                self.syn_targets[(dip, dport)] -= 1
                if self.syn_targets[(dip, dport)] <= 0:
                    del self.syn_targets[(dip, dport)]
            self.ips[dip] -= 1
            if self.ips[dip] <= 0:
                del self.ips[dip]
            if dport is not None:
                self.ports[dport] -= 1
                if self.ports[dport] <= 0:
                    del self.ports[dport]
            self.syn -= syn; self.synack -= synack; self.ack -= ack
            self.rst -= rst; self.echo -= echo; self.udp -= udp


class SourceWindowTracker:
    """Sliding-window statistics for every source IP.

    The window ends at the newest packet timestamp seen so far (across all
    sources) and reaches back `window_seconds`. Memory stays bounded because
    old events are removed and idle sources are deleted.
    Assumes timestamps are (roughly) non-decreasing, as in a pcap or live capture.
    """

    def __init__(self, window_seconds: float = DEFAULT_CONFIG.window_seconds) -> None:
        self.window_seconds = float(window_seconds)
        self._sources: Dict[str, _SourceState] = {}
        self._latest: Optional[float] = None
        self._lock = threading.RLock()

    def update(self, record: PacketRecord) -> None:
        with self._lock:
            if self._latest is None or record.timestamp > self._latest:
                self._latest = record.timestamp
            state = self._sources.get(record.src_ip)
            if state is None:
                state = self._sources[record.src_ip] = _SourceState()
            state.add(record)
            self._expire_all()

    def _expire_all(self) -> None:
        cutoff = self._latest - self.window_seconds
        for ip in list(self._sources):
            st = self._sources[ip]
            st.expire(cutoff)
            if not st.events:
                del self._sources[ip]

    @staticmethod
    def _to_dict(st: _SourceState, window: float) -> Dict[str, float]:
        n = len(st.events)
        span = (st.events[-1][0] - st.events[0][0]) if n else 0.0
        return {
            "packet_count": n,
            "byte_count": st.bytes,
            "packets_per_sec": n / window,
            "distinct_dst_ports": len(st.ports),
            "distinct_dst_ips": len(st.ips),
            "syn_count": st.syn,
            "synack_count": st.synack,
            "ack_count": st.ack,
            "rst_count": st.rst,
            "icmp_echo_request_count": st.echo,
            "udp_count": st.udp,
            "scan_distinct_ports": max((len(c) for c in st.probes.values()), default=0),
            "syn_top_target_count": max(st.syn_targets.values(), default=0),
            "window_span": max(span, 0.0),
        }

    def get_stats(self, src_ip: str) -> Dict[str, float]:
        """Stats for one source (all zeros if unseen or already expired)."""
        with self._lock:
            st = self._sources.get(src_ip)
            return self._to_dict(st, self.window_seconds) if st else _empty_stats()

    def snapshot(self) -> Dict[str, Dict[str, float]]:
        """Stats for every source currently inside the window."""
        with self._lock:
            return {ip: self._to_dict(st, self.window_seconds)
                    for ip, st in sorted(self._sources.items())}


# ---------------------------------------------------------------------------
# B) Bidirectional flows
# ---------------------------------------------------------------------------



def _endpoint(ip: str, port: Optional[int]) -> Tuple[str, int]:
    return (ip, port if port is not None else 0)


def flow_key(r: PacketRecord) -> tuple:
    """Direction-independent 5-tuple: (proto, endpoint_a, endpoint_b), sorted."""
    a, b = _endpoint(r.src_ip, r.src_port), _endpoint(r.dst_ip, r.dst_port)
    return (r.proto,) + ((a, b) if a <= b else (b, a))


@dataclass
class Flow:
    """One bidirectional flow. 'Forward' = direction of the first packet seen."""
    key: tuple
    proto: str
    src_ip: str            # initiator (sender of first packet)
    dst_ip: str
    src_port: int
    dst_port: int
    start_time: float
    last_seen: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    syn_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    ack_count: int = 0
    fin_fwd: bool = False
    fin_bwd: bool = False
    # Direction details used to derive NSL-KDD connection flags (S0, REJ, SF ...)
    syn_fwd: int = 0       # SYN packets sent by the initiator
    syn_bwd: int = 0       # SYN packets sent by the responder (i.e. SYN/ACK)
    rst_fwd: bool = False
    rst_bwd: bool = False
    icmp_type: Optional[int] = None   # ICMP type of the first packet

    @property
    def duration(self) -> float:
        return self.last_seen - self.start_time

    @property
    def total_packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def total_bytes(self) -> int:
        return self.fwd_bytes + self.bwd_bytes

    @property
    def mean_packet_size(self) -> float:
        return self.total_bytes / self.total_packets if self.total_packets else 0.0

    @property
    def packets_per_sec(self) -> float:
        return self.total_packets / self.duration if self.duration > 0 else 0.0

    @property
    def bytes_per_sec(self) -> float:
        return self.total_bytes / self.duration if self.duration > 0 else 0.0


class FlowTracker:
    """Groups packets into bidirectional flows and reports finished flows.

    A flow ends when:
      * it is idle for more than `idle_timeout` seconds (packet time), or
      * a TCP RST is seen, or
      * a TCP FIN has been seen in BOTH directions (normal close).
        (A lone FIN is left to the idle timeout so the peer's reply stays in the flow.)
    Register callbacks with `on_expire(fn)`; each gets the finished Flow.
    """

    SWEEP_INTERVAL = 1.0  # seconds of packet time between idle sweeps

    def __init__(self, idle_timeout: float = DEFAULT_CONFIG.flow_idle_timeout) -> None:
        self.idle_timeout = float(idle_timeout)
        self._flows: Dict[tuple, Flow] = {}
        self._callbacks: List[Callable[[Flow], None]] = []
        self._last_sweep: Optional[float] = None
        self._lock = threading.RLock()

    def on_expire(self, callback: Callable[[Flow], None]) -> None:
        self._callbacks.append(callback)

    def __len__(self) -> int:
        return len(self._flows)

    def _finish(self, flow: Flow) -> None:
        self._flows.pop(flow.key, None)
        for cb in self._callbacks:
            cb(flow)

    def update(self, r: PacketRecord) -> None:
        with self._lock:
            self._sweep(r.timestamp)
            key = flow_key(r)
            flow = self._flows.get(key)
            if flow is not None and r.timestamp - flow.last_seen > self.idle_timeout:
                self._finish(flow)       # stale: close it, start a new one
                flow = None
            if flow is None:
                flow = Flow(key, r.proto, r.src_ip, r.dst_ip,
                            r.src_port or 0, r.dst_port or 0, r.timestamp, r.timestamp)
                flow.icmp_type = r.icmp_type
                self._flows[key] = flow

            forward = (r.src_ip == flow.src_ip and (r.src_port or 0) == flow.src_port)
            if forward:
                flow.fwd_packets += 1
                flow.fwd_bytes += r.length
            else:
                flow.bwd_packets += 1
                flow.bwd_bytes += r.length
            flow.last_seen = max(flow.last_seen, r.timestamp)

            if r.proto == "TCP":
                f = r.tcp_flags
                flow.syn_count += "S" in f
                flow.fin_count += "F" in f
                flow.rst_count += "R" in f
                flow.ack_count += "A" in f
                if "S" in f:
                    if forward:
                        flow.syn_fwd += 1
                    else:
                        flow.syn_bwd += 1
                if "R" in f:
                    if forward:
                        flow.rst_fwd = True
                    else:
                        flow.rst_bwd = True
                if "F" in f:
                    if forward:
                        flow.fin_fwd = True
                    else:
                        flow.fin_bwd = True
                if "R" in f or (flow.fin_fwd and flow.fin_bwd):
                    self._finish(flow)

    def _sweep(self, now: float) -> None:
        if self._last_sweep is not None and now - self._last_sweep < self.SWEEP_INTERVAL:
            return
        self._last_sweep = now
        for flow in [f for f in self._flows.values()
                     if now - f.last_seen > self.idle_timeout]:
            self._finish(flow)

    def flush(self) -> None:
        """Expire every remaining flow (call at the end of a pcap)."""
        with self._lock:
            for flow in list(self._flows.values()):
                self._finish(flow)


# ---------------------------------------------------------------------------
# C) Feature vector for the ML model
# ---------------------------------------------------------------------------

FEATURE_NAMES: List[str] = [
    "duration",           # last_seen - start_time, seconds (0 for a 1-packet flow)
    "fwd_packets",        # packets from initiator to responder
    "bwd_packets",        # packets from responder to initiator
    "fwd_bytes",          # IP bytes initiator -> responder
    "bwd_bytes",          # IP bytes responder -> initiator
    "total_packets",      # fwd_packets + bwd_packets
    "total_bytes",        # fwd_bytes + bwd_bytes
    "mean_packet_size",   # total_bytes / total_packets
    "packets_per_sec",    # total_packets / duration (0.0 if duration == 0)
    "bytes_per_sec",      # total_bytes / duration (0.0 if duration == 0)
    "syn_count",          # packets with SYN set (both directions)
    "fin_count",          # packets with FIN set
    "rst_count",          # packets with RST set
    "ack_count",          # packets with ACK set
    "dst_port",           # responder port (0 for ICMP/other)
    "is_tcp",             # 1.0 if TCP else 0.0
    "is_udp",             # 1.0 if UDP else 0.0
    "is_icmp",            # 1.0 if ICMP else 0.0
]


def flow_to_features(flow: Flow) -> List[float]:
    """Feature vector for one flow, in exactly the order of FEATURE_NAMES."""
    values = {
        "duration": flow.duration,
        "fwd_packets": flow.fwd_packets,
        "bwd_packets": flow.bwd_packets,
        "fwd_bytes": flow.fwd_bytes,
        "bwd_bytes": flow.bwd_bytes,
        "total_packets": flow.total_packets,
        "total_bytes": flow.total_bytes,
        "mean_packet_size": flow.mean_packet_size,
        "packets_per_sec": flow.packets_per_sec,
        "bytes_per_sec": flow.bytes_per_sec,
        "syn_count": flow.syn_count,
        "fin_count": flow.fin_count,
        "rst_count": flow.rst_count,
        "ack_count": flow.ack_count,
        "dst_port": flow.dst_port,
        "is_tcp": flow.proto == "TCP",
        "is_udp": flow.proto == "UDP",
        "is_icmp": flow.proto == "ICMP",
    }
    return [float(values[name]) for name in FEATURE_NAMES]


def flows_to_csv(flows: Iterable[Flow], path: str, label: Optional[str] = None) -> int:
    """Write flows to CSV: src_ip, dst_ip, <FEATURE_NAMES...>[, label]. Returns row count."""
    header = ["src_ip", "dst_ip"] + FEATURE_NAMES + (["label"] if label is not None else [])
    n = 0
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        for f in flows:
            row = [f.src_ip, f.dst_ip] + flow_to_features(f)
            if label is not None:
                row.append(label)
            w.writerow(row)
            n += 1
    return n
