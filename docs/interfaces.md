# Interfaces (for detector and ML teammates)

## PacketRecord (`capture/packet_record.py`)
| Field | Type | Notes |
|---|---|---|
| timestamp | float | capture time (epoch seconds) |
| src_ip, dst_ip | str | IPv4 onlyokay noe 
| proto | str | `"TCP"`, `"UDP"`, `"ICMP"`, `"OTHER"` |
| src_port, dst_port | int \| None | None unless TCP/UDP |
| tcp_flags | str | letters in order `S F R P A U E C`, e.g. `"S"`, `"SA"`, `"A"`, `"FA"`; `""` if not TCP |
| length | int | IP total length, bytes |
| icmp_type | int \| None | 8 = echo request, 0 = echo reply |

## Getting packets
```python
from capture.sniffer import read_pcap, start_capture

for rec in read_pcap("logs/pcaps/normal_01.pcap"):   # offline, in file order
    ...

start_capture(callback, iface="vboxnet0", bpf_filter=None, count=0,
              timeout=None, pcap_out=None)            # live, needs root; callback(rec)
```

## SourceWindowTracker stats (`capture/flow_tracker.py`)
```python
t = SourceWindowTracker(window_seconds=10)
t.update(rec); t.get_stats("10.0.0.1"); t.snapshot()   # {src_ip: stats}
```
Window = last `window_seconds` of **packet** time. Keys:

| Key | Meaning |
|---|---|
| packet_count, byte_count | packets / IP bytes sent by the source in the window |
| packets_per_sec | packet_count / window_seconds |
| distinct_dst_ports, distinct_dst_ips | unique destinations contacted |
| syn_count | pure SYN (SYN set, ACK not set) |
| synack_count | flags exactly `SA` |
| ack_count | packets with ACK set (includes `SA`, `FA`) |
| rst_count | packets with RST set |
| icmp_echo_request_count | ICMP type 8 |
| udp_count | UDP packets |

## Flows and ML features
```python
ft = FlowTracker(idle_timeout=30); ft.on_expire(callback); ft.update(rec); ft.flush()
flow_to_features(flow) -> list[float]     # order == FEATURE_NAMES
flows_to_csv(flows, "out.csv", label="normal")   # src_ip,dst_ip,<features>[,label]
```
Flows are bidirectional; "forward" = direction of the first packet. A flow ends on idle
timeout, RST, or FIN seen in both directions. Rates are `0.0` when duration is 0.

| Feature | Definition |
|---|---|
| duration | last_seen - start_time (s) |
| fwd_packets / bwd_packets | packets initiator->responder / responder->initiator |
| fwd_bytes / bwd_bytes | IP bytes in each direction |
| total_packets, total_bytes | sums of the above |
| mean_packet_size | total_bytes / total_packets |
| packets_per_sec, bytes_per_sec | totals / duration |
| syn_count, fin_count, rst_count, ack_count | packets with that flag (either direction) |
| dst_port | responder port (0 if none) |
| is_tcp, is_udp, is_icmp | 1.0 / 0.0 |

## Shared alert format
```json
{"timestamp": 1730000000.123, "source_ip": "10.0.0.1",
 "attack_type": "port_scan", "detector": "rule"}
```
`timestamp` = packet time (float), `detector` is `"rule"` or `"ml"`.
