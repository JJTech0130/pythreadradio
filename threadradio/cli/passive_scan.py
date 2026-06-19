"""
passive_scan.py — Passive 802.15.4 network discovery CLI.

Listens without transmitting and accumulates a topology picture of all
Thread and Zigbee networks visible on the selected channels.

Usage:
    sudo passivescan                          # hop all channels, run forever
    sudo passivescan -c 15                    # fixed channel 15
    sudo passivescan --channels 11,15,20,25   # specific channel set
    sudo passivescan --dwell 1000 --timeout 60
    sudo passivescan --events                 # print each discovery as it occurs
    sudo passivescan --json                   # final topology as JSON
"""

import argparse
import json
import sys
import time

from ..hardware.apple import AppleRadio
from ..passive_scan.scanner import passive_scan
from ..passive_scan.observer import TopologyObserver, _network_to_dict

_ROLE_ABBREV = {
    "coordinator":  "C",
    "router":       "R",
    "end_device":   "E",
    "border_router":"B",
    "scanner":      "S",
}


def _fmt_roles(roles: set[str]) -> str:
    return "".join(sorted(_ROLE_ABBREV.get(r, "?") for r in roles)) or "-"

def proto_pretty(proto: str) -> str:
    if proto == "ieee80215":
        return "802.15.4"
    elif proto == "thread":
        return "Thread"
    elif proto == "zigbee":
        return "Zigbee"
    else:
        return proto
def _print_summary(observer: TopologyObserver) -> None:
    snap = observer.snapshot()
    nets = snap["networks"]

    ch_str = "  ".join(
        f"ch{ch}:{cnt}" for ch, cnt in snap["channel_counts"].items()
    )
    print(f"  frames={snap['total_frames']}   {ch_str}")

    if not nets:
        print("  (no networks observed yet)")
        return

    print()
    for pan_hex, net in nets.items():
        proto    = net["protocol"]
        name_tag = f"  \"{net['name']}\"" if net.get("name") else ""
        ch_set   = ",".join(str(c) for c in net["channels"])
        join_tag = "  [OPEN]" if net["permit_joining"] else ""
        print(f"  PAN {pan_hex}  [{proto_pretty(proto)}]{name_tag}  ch={ch_set}"
              f"  frames={net['frame_count']}{join_tag}")

        devs = net["devices"]
        if not devs:
            continue
        hdr = f"    {'Address':<20} {'Role':<5} {'ch':<6} {'dBm':>4} {'Tx':>5} {'Rx':>5}  Parent"
        print(hdr)
        print("    " + "─" * (len(hdr) - 4))
        for d in devs:
            addr   = d["short_addr"] or (d["ext_addr"] or "?")[:18]
            roles  = _fmt_roles(set(d["roles"]))
            ch_d   = ",".join(str(c) for c in d["channels"])
            rssi   = f"{d['rssi_avg']:.0f}" if d["rssi_avg"] is not None else "?"
            parent = d["parent_short"] or ""
            name   = f"  ({d['network_name']})" if d.get("network_name") else ""
            print(f"    {addr:<20} {roles:<5} {ch_d:<6} {rssi:>4} "
                  f"{d['tx']:>5} {d['rx']:>5}  {parent}{name}")
        print()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="passivescan",
        description="Passively listen for IEEE 802.15.4 (Thread / Zigbee) traffic.",
    )
    ch_group = parser.add_mutually_exclusive_group()
    ch_group.add_argument(
        "-c", "--channel", type=int, metavar="CH",
        help="Listen on a single channel (11-26).",
    )
    ch_group.add_argument(
        "--channels", metavar="CH[,CH...]",
        help="Comma-separated channel list, e.g. 11,15,20,25.",
    )
    parser.add_argument(
        "--dwell", type=int, default=500, metavar="MS",
        help="Dwell time per channel in milliseconds (default: 500).",
    )
    parser.add_argument(
        "--timeout", type=float, default=None, metavar="SEC",
        help="Stop after this many seconds.",
    )
    parser.add_argument(
        "--summary-interval", type=float, default=10.0, metavar="SEC",
        help="Print topology summary every N seconds (default: 10).",
    )
    parser.add_argument(
        "--events", action="store_true",
        help="Print each topology event (new device, parent link, etc.) as it occurs.",
    )
    parser.add_argument(
        "--json", action="store_true",
        help="Output final topology snapshot as JSON instead of a table.",
    )
    parser.add_argument(
        "--no-reset", action="store_true",
        help="Skip NCP reset on startup.",
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Print every Spinel TX/RX frame to stderr.",
    )
    args = parser.parse_args()

    if args.channel is not None:
        channels = [args.channel]
    elif args.channels is not None:
        channels = [int(c.strip()) for c in args.channels.split(",")]
    else:
        channels = list(range(11, 27))

    deadline = (time.monotonic() + args.timeout) if args.timeout else None

    if len(channels) == 1:
        ch_desc = str(channels[0])
    elif channels == list(range(channels[0], channels[-1] + 1)):
        ch_desc = f"{channels[0]}-{channels[-1]}"
    else:
        ch_desc = ",".join(str(c) for c in channels)

    timeout_desc = f"timeout {args.timeout}s" if args.timeout else "continuous"
    print(
        f"Passive scan  ch={ch_desc}  dwell={args.dwell}ms  {timeout_desc} …",
        file=sys.stderr,
    )

    observer    = TopologyObserver()
    next_summary = time.monotonic() + args.summary_interval

    with AppleRadio(debug=args.debug) as radio:
        if not args.no_reset:
            radio.reset()
        try:
            for cap in passive_scan(radio, channels=channels, dwell_ms=args.dwell,
                                    deadline=deadline):
                new_events = observer.on_frame(cap)
                if args.events:
                    for ev in new_events:
                        ts = time.strftime("%H:%M:%S")
                        print(f"[{ts}] [{ev.kind}] {ev.detail}", flush=True)

                if not args.json and time.monotonic() >= next_summary:
                    print(f"\n── {time.strftime('%H:%M:%S')} "
                          f"{'─' * 50}", flush=True)
                    _print_summary(observer)
                    next_summary = time.monotonic() + args.summary_interval

        except KeyboardInterrupt:
            print("\nStopped.", file=sys.stderr)

    print(f"\n── Final  {time.strftime('%H:%M:%S')} {'─' * 47}", flush=True)
    if args.json:
        print(json.dumps(observer.snapshot(), indent=2))
    else:
        _print_summary(observer)
