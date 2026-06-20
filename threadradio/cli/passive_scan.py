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
    sudo passivescan --pyvis                  # live HTML network graphs
"""

import argparse
import json
import sys
import time
from pathlib import Path

from ..hardware.apple import AppleRadio
from ..passive_scan.scanner import passive_scan
from ..passive_scan.observer import TopologyObserver, _network_to_dict

try:
    from pyvis.network import Network as _PyvisNet
    _PYVIS = True
except ImportError:
    _PYVIS = False

# ── Pyvis constants ───────────────────────────────────────────────────────────

_PALETTE = [
    "#4e79a7", "#f28e2b", "#e15759", "#76b7b2", "#59a14f",
    "#edc948", "#b07aa1", "#ff9da7", "#9c755f", "#bab0ac",
]

_ROLE_SHAPE = {
    "coordinator":   "star",
    "border_router": "square",
    "router":        "diamond",
    "end_device":    "dot",
    "scanner":       "triangleDown",
}

_ROLE_SIZE = {
    "coordinator":   32,
    "border_router": 26,
    "router":        20,
    "end_device":    12,
    "scanner":       10,
}

_ROLE_PRIORITY = ["coordinator", "border_router", "router", "end_device", "scanner"]

_ROLE_ABBREV = {
    "coordinator":   "C",
    "router":        "R",
    "end_device":    "E",
    "border_router": "B",
    "scanner":       "S",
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
    return proto


def _best_role(roles: set[str]) -> str:
    for r in _ROLE_PRIORITY:
        if r in roles:
            return r
    return "end_device"


class PyvisGraphManager:
    """Writes one interactive HTML graph per PAN and a summary index.html."""

    def __init__(self, out_dir: str) -> None:
        self._dir = Path(out_dir)
        self._dir.mkdir(parents=True, exist_ok=True)
        self._colors: dict[int, str] = {}
        self._idx = 0
        print(f"[pyvis] graphs → {self._dir.resolve()}", file=sys.stderr)

    def _color(self, pan_id: int) -> str:
        if pan_id not in self._colors:
            self._colors[pan_id] = _PALETTE[self._idx % len(_PALETTE)]
            self._idx += 1
        return self._colors[pan_id]

    def update(self, observer: TopologyObserver) -> None:
        snap = observer.snapshot()
        for pan_hex, net_data in snap["networks"].items():
            pan_id = int(pan_hex, 16)
            try:
                self._write_pan(pan_hex, net_data, self._color(pan_id))
            except Exception as exc:
                print(f"[pyvis] error writing {pan_hex}: {exc}", file=sys.stderr)
        self._write_index(snap)

    def _write_pan(self, pan_hex: str, net_data: dict, color: str) -> None:
        proto    = net_data.get("protocol", "ieee80215")
        name     = net_data.get("name")
        channels = ",".join(str(c) for c in net_data.get("channels", []))
        permit   = net_data.get("permit_joining", False)

        g = _PyvisNet(
            height="90vh", width="100%",
            bgcolor="#0f0f23", font_color="#e8e8e8",
            directed=True, notebook=False,
        )
        g.set_options("""{
          "physics": {
            "barnesHut": {
              "gravitationalConstant": -8000,
              "centralGravity": 0.3,
              "springLength": 130,
              "springConstant": 0.04,
              "damping": 0.1
            }
          },
          "edges": {
            "smooth": {"type": "continuous"},
            "color": {"inherit": false}
          },
          "interaction": {"hover": true, "tooltipDelay": 100}
        }""")

        # index short_addr → node_id for edge wiring
        short_to_node: dict[str, str] = {}
        for dev in net_data.get("devices", []):
            node_id = dev["short_addr"] or dev["ext_addr"] or "?"
            if dev["short_addr"]:
                short_to_node[dev["short_addr"]] = node_id

        for dev in net_data.get("devices", []):
            node_id = dev["short_addr"] or dev["ext_addr"] or "?"
            roles   = set(dev["roles"])
            role    = _best_role(roles)
            shape   = _ROLE_SHAPE.get(role, "ellipse")
            size    = _ROLE_SIZE.get(role, 12)
            rssi    = f"{dev['rssi_avg']:.0f} dBm" if dev["rssi_avg"] is not None else "?"
            ch_str  = ",".join(str(c) for c in dev["channels"])
            label   = node_id + ("\n" + _fmt_roles(roles) if roles else "")

            tooltip = (
                f"<b>{node_id}</b><br>"
                f"Roles: {', '.join(sorted(roles)) or '—'}<br>"
                f"Protocol: {proto_pretty(dev.get('protocol', ''))}<br>"
                f"Channel(s): {ch_str}<br>"
                f"RSSI: {rssi}<br>"
                f"TX: {dev['tx']}  RX: {dev['rx']}<br>"
                f"Frames: {dev['frame_count']}"
            )
            if dev.get("network_name"):
                tooltip += f"<br>Network: {dev['network_name']}"
            if dev.get("last_frame_counter") is not None:
                tooltip += f"<br>Frame ctr: {dev['last_frame_counter']}"
            if dev.get("permit_joining"):
                tooltip += "<br><b>Joining: OPEN</b>"

            border = "#ffd700" if role in ("coordinator", "border_router") else "#cccccc"
            g.add_node(
                node_id, label=label, title=tooltip,
                shape=shape, size=size,
                color={
                    "background": color, "border": border,
                    "highlight": {"background": "#ffffff", "border": "#ffd700"},
                    "hover": {"background": "#dddddd", "border": border},
                },
            )

        for dev in net_data.get("devices", []):
            child_id     = dev["short_addr"] or dev["ext_addr"] or "?"
            parent_short = dev.get("parent_short")
            if parent_short and parent_short in short_to_node:
                parent_id = short_to_node[parent_short]
                if child_id != parent_id:
                    g.add_edge(
                        child_id, parent_id,
                        title="parent link",
                        arrows="to",
                        color={"color": "#888888", "opacity": 0.7},
                        width=1.5,
                    )

        title_str = f"PAN {pan_hex} — {proto_pretty(proto)}"
        if name:
            title_str = f'"{name}" ({title_str})'
        title_str += f" | ch={channels} | {'OPEN' if permit else 'closed'} | {net_data['frame_count']} frames"

        try:
            html = g.generate_html()
        except Exception:
            tmp = self._dir / f"pan_{pan_hex[2:]}.html"
            g.show(str(tmp), notebook=False)
            html = tmp.read_text()

        inject = (
            f'  <meta http-equiv="refresh" content="5">\n'
            f'  <title>{title_str}</title>\n'
            f'  <style>body{{margin:0;padding:0}}</style>\n'
        )
        html = html.replace("<head>", "<head>\n" + inject, 1)
        (self._dir / f"pan_{pan_hex[2:]}.html").write_text(html)

    def _write_index(self, snap: dict) -> None:
        networks = snap.get("networks", {})
        total    = snap.get("total_frames", 0)
        ch_str   = "  ".join(
            f"ch{ch}:{cnt}" for ch, cnt in snap.get("channel_counts", {}).items()
        )
        rows = []
        first_pan = None
        for pan_hex, net in sorted(networks.items()):
            if first_pan is None:
                first_pan = f"pan_{pan_hex[2:]}.html"
            proto   = proto_pretty(net.get("protocol", ""))
            name    = net.get("name") or ""
            chans   = ",".join(str(c) for c in net.get("channels", []))
            ndev    = len(net.get("devices", []))
            permit  = "✓ OPEN" if net.get("permit_joining") else ""
            fname   = f"pan_{pan_hex[2:]}.html"
            bg      = self._colors.get(int(pan_hex, 16), "#4e79a7")
            rows.append(
                f'<tr class="pan-row" data-pan="{fname}">'
                f'<td><span style="display:inline-block;width:10px;height:10px;'
                f'background:{bg};border-radius:2px;margin-right:6px"></span>'
                f'<a href="{fname}" target="gf" onclick="event.stopPropagation()">{pan_hex}</a></td>'
                f'<td>{proto}</td><td>{name}</td><td>{chans}</td>'
                f'<td>{ndev}</td><td style="color:#59a14f">{permit}</td>'
                f'<td>{net.get("frame_count", 0)}</td>'
                f'</tr>'
            )

        table_body = "\n".join(rows) if rows else '<tr><td colspan="7">No networks yet…</td></tr>'
        iframe_src = first_pan or ""

        (self._dir / "index.html").write_text(f"""<!DOCTYPE html>
<html>
<head>
  <title>Passive Scan — Networks</title>
  <style>
    *{{box-sizing:border-box;margin:0;padding:0}}
    body{{font-family:monospace;background:#0f0f23;color:#e8e8e8;display:flex;flex-direction:column;height:100vh}}
    #hdr{{background:#1a1a3e;padding:8px 14px;font-size:13px;color:#aaa;border-bottom:1px solid #333;display:flex;align-items:center;gap:16px}}
    #hdr b{{color:#e8e8e8}}
    #refresh-badge{{margin-left:auto;font-size:11px;color:#666}}
    #top{{overflow-x:auto;max-height:35vh;border-bottom:1px solid #333}}
    table{{border-collapse:collapse;width:100%;font-size:12px}}
    th,td{{padding:5px 12px;text-align:left;border-bottom:1px solid #222;white-space:nowrap}}
    th{{background:#12122e;color:#999;position:sticky;top:0}}
    tr.pan-row{{cursor:pointer}}
    tr.pan-row:hover{{background:#1a1a3e}}
    tr.pan-row.active{{background:#1a1a3e;outline:1px solid #4e79a7}}
    a{{color:#76b7b2;text-decoration:none}}
    iframe{{flex:1;border:none;background:#0f0f23}}
  </style>
</head>
<body>
<div id="hdr">
  <b>Passive 802.15.4 Scan</b>
  <span>frames: <b>{total}</b></span>
  <span>{ch_str}</span>
  <span id="refresh-badge">auto-refresh 10s</span>
</div>
<div id="top">
<table>
  <tr><th>PAN</th><th>Protocol</th><th>Name</th><th>Channels</th><th>Devices</th><th>Joining</th><th>Frames</th></tr>
  {table_body}
</table>
</div>
<iframe id="gf" name="gf"></iframe>
<script>
  const DEFAULT_SRC = {repr(iframe_src)};

  function getParam(k) {{
    return new URLSearchParams(location.search).get(k);
  }}
  function setParam(k, v) {{
    const p = new URLSearchParams(location.search);
    p.set(k, v);
    history.replaceState(null, '', '?' + p.toString());
  }}

  function selectPan(fname) {{
    document.getElementById('gf').src = fname;
    setParam('pan', fname);
    document.querySelectorAll('tr.pan-row').forEach(r =>
      r.classList.toggle('active', r.dataset.pan === fname)
    );
  }}

  // Restore selection from URL on load
  const initial = getParam('pan') || DEFAULT_SRC;
  if (initial) selectPan(initial);

  // Wire up row clicks
  document.querySelectorAll('tr.pan-row').forEach(r => {{
    r.addEventListener('click', () => selectPan(r.dataset.pan));
  }});

  // Auto-refresh the page while preserving ?pan= selection
  let countdown = 10;
  const badge = document.getElementById('refresh-badge');
  setInterval(() => {{
    countdown--;
    badge.textContent = `auto-refresh ${{countdown}}s`;
    if (countdown <= 0) {{
      // Reload preserves the ?pan= param already in the URL
      location.reload();
    }}
  }}, 1000);
</script>
</body>
</html>
""")
        print(f"[pyvis] updated {len(networks)} network(s)", file=sys.stderr)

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
        hdr = f"    {'Short':<8} {'Extended':<18} {'Role':<5} {'ch':<6} {'dBm':>4} {'Tx':>5} {'Rx':>5}  Parent"
        print(hdr)
        print("    " + "─" * (len(hdr) - 4))
        for d in devs:
            short  = d["short_addr"] or "─"
            ext    = d["ext_addr"] or "─"
            roles  = _fmt_roles(set(d["roles"]))
            ch_d   = ",".join(str(c) for c in d["channels"])
            rssi   = f"{d['rssi_avg']:.0f}" if d["rssi_avg"] is not None else "?"
            parent = d["parent_short"] or ""
            name   = f"  ({d['network_name']})" if d.get("network_name") else ""
            print(f"    {short:<8} {ext:<18} {roles:<5} {ch_d:<6} {rssi:>4} "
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
        "--active", action="store_true",
        help="Inject a broadcast beacon request at the start of each channel dwell "
             "to solicit Thread and Zigbee beacon responses.  The full dwell window "
             "still captures all traffic, whether triggered by this probe or not.",
    )
    parser.add_argument(
        "--no-reset", action="store_true",
        help="Skip NCP reset on startup.",
    )
    parser.add_argument(
        "--debug", action="store_true",
        help="Print every Spinel TX/RX frame to stderr.",
    )
    parser.add_argument(
        "--pyvis", action="store_true",
        help="Write live-updating HTML network graphs (requires: pip install pyvis).",
    )
    parser.add_argument(
        "--pyvis-dir", default="./scan_graphs", metavar="DIR",
        help="Directory for pyvis HTML output (default: ./scan_graphs).",
    )
    args = parser.parse_args()

    if args.pyvis and not _PYVIS:
        sys.exit("--pyvis requires pyvis: pip install pyvis")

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
    mode_desc = "active+passive" if args.active else "passive"
    print(
        f"{mode_desc} scan  ch={ch_desc}  dwell={args.dwell}ms  {timeout_desc} …",
        file=sys.stderr,
    )

    observer     = TopologyObserver()
    next_summary = time.monotonic() + args.summary_interval
    pyvis_mgr    = PyvisGraphManager(args.pyvis_dir) if args.pyvis else None
    next_pyvis   = time.monotonic() + args.summary_interval

    with AppleRadio(debug=args.debug) as radio:
        if not args.no_reset:
            radio.reset()
        try:
            for cap in passive_scan(radio, channels=channels, dwell_ms=args.dwell,
                                    deadline=deadline, active=args.active):
                new_events = observer.on_frame(cap)
                if args.events:
                    for ev in new_events:
                        ts = time.strftime("%H:%M:%S")
                        print(f"[{ts}] [{ev.kind}] {ev.detail}", flush=True)

                now = time.monotonic()

                if not args.json and now >= next_summary:
                    print(f"\n── {time.strftime('%H:%M:%S')} "
                          f"{'─' * 50}", flush=True)
                    _print_summary(observer)
                    next_summary = now + args.summary_interval

                if pyvis_mgr:
                    has_new_net = any(ev.kind == "new_network" for ev in new_events)
                    if has_new_net or now >= next_pyvis:
                        pyvis_mgr.update(observer)
                        next_pyvis = now + args.summary_interval

        except KeyboardInterrupt:
            print("\nStopped.", file=sys.stderr)

    print(f"\n── Final  {time.strftime('%H:%M:%S')} {'─' * 47}", flush=True)
    if args.json:
        print(json.dumps(observer.snapshot(), indent=2))
    else:
        _print_summary(observer)
    if pyvis_mgr:
        pyvis_mgr.update(observer)
        print(f"[pyvis] final graphs written to {Path(args.pyvis_dir).resolve()}", file=sys.stderr)
