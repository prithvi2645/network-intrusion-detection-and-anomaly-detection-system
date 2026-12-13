"""Send REAL (but small, bounded) attack-like traffic from this machine for IDS testing.

Safety: the target must be loopback or a private (RFC1918) address, and every
attack has a hard packet cap. Only use it on your own machine or isolated lab.
Needs root (raw packets). Run the IDS on the matching interface at the same time:

    sudo .venv/bin/python lab/simulate_attack.py --attack all            # target 127.0.0.1
    sudo .venv/bin/python main.py --iface lo --record-metrics            # in another terminal

  --attack portscan | synflood | icmpflood | all
"""
from __future__ import annotations

import argparse
import ipaddress
import os
import random
import sys
import time

MAX_PACKETS = 2000   # hard cap per attack


def is_admin() -> bool:
    """Root on Linux/macOS, Administrator on Windows (os.geteuid does not exist there)."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def check_target(target: str) -> str:
    ip = ipaddress.ip_address(target)
    if not (ip.is_loopback or ip.is_private):
        raise SystemExit(f"refusing {target}: only loopback/private addresses are allowed")
    return str(ip)


def _send(pkts_iter, rate: float) -> int:
    from scapy.all import conf, send
    sock = conf.L3socket()
    n, delay = 0, 1.0 / rate
    try:
        for p in pkts_iter:
            sock.send(p)
            n += 1
            time.sleep(delay)
    finally:
        sock.close()
    return n


def portscan(target, count, rate):
    from scapy.all import IP, TCP
    sport = random.randint(20000, 60000)
    return _send((IP(dst=target) / TCP(sport=sport, dport=1000 + i, flags="S")
                  for i in range(count)), rate)


def synflood(target, count, rate, port=80):
    from scapy.all import IP, TCP
    return _send((IP(dst=target) / TCP(sport=random.randint(1024, 65000), dport=port, flags="S")
                  for _ in range(count)), rate)


def icmpflood(target, count, rate):
    from scapy.all import ICMP, IP
    return _send((IP(dst=target) / ICMP(type=8) for _ in range(count)), rate)


ATTACKS = {  # name: (function, default count, default rate pkts/s)
    "portscan": (portscan, 60, 30),
    "synflood": (synflood, 400, 200),
    "icmpflood": (icmpflood, 200, 100),
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--attack", choices=[*ATTACKS, "all"], default="all")
    p.add_argument("--target", default="127.0.0.1")
    p.add_argument("--count", type=int, help="packets per attack (default depends on attack)")
    p.add_argument("--rate", type=float, help="packets per second")
    p.add_argument("--gap", type=float, default=12, help="seconds between attacks in 'all' (default 12, > window)")
    a = p.parse_args(argv)
    target = check_target(a.target)
    if not is_admin():
        print("ERROR: raw packets need root/Administrator (use sudo with the venv python)", file=sys.stderr)
        return 1
    names = list(ATTACKS) if a.attack == "all" else [a.attack]
    for i, name in enumerate(names):
        fn, dcount, drate = ATTACKS[name]
        count = min(a.count or dcount, MAX_PACKETS)
        print(f"[{name}] sending {count} packets to {target} ...", flush=True)
        n = fn(target, count, a.rate or drate)
        print(f"[{name}] done ({n} packets)", flush=True)
        if i < len(names) - 1:
            time.sleep(a.gap)
    return 0


if __name__ == "__main__":
    sys.exit(main())
