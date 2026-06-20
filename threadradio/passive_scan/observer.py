"""
observer.py — Passive scan state accumulator.

Converts a stream of CapturedFrames into a growing picture of nearby
802.15.4 devices, networks, and their topology relationships.

Each call to on_frame() updates internal state and returns any notable
Events generated (new device seen, parent-child link inferred, etc.).
"""

import time
from collections import deque
from dataclasses import dataclass, field

from .parsers.mac import (
    MacHeader,
    FRAME_TYPE_BEACON, FRAME_TYPE_DATA, FRAME_TYPE_CMD,
    CMD_DATA_REQUEST, CMD_ASSOC_REQUEST, CMD_ASSOC_RESPONSE, CMD_BEACON_REQUEST,
    ADDR_NONE, SF_PAN_COORDINATOR, SF_ASSOC_PERMITTED,
    parse_mac_header,
)
from .parsers.protocol import ProtocolRegistry, PROTO_THREAD, PROTO_ZIGBEE, PROTO_IEEE80215
from .parsers import thread_nwk, zigbee_nwk
from ..thread.beacon import parse_frame as _parse_thread_beacon
from ..zigbee.beacon import parse_frame as _parse_zigbee_beacon


# ── Raw captured frame ────────────────────────────────────────────────────────

@dataclass
class CapturedFrame:
    raw:          bytes
    channel:      int
    rssi:         int
    lqi:          int
    timestamp_us: int
    noise:        int = 0
    recv_err:     int = 0


# ── Per-device state ──────────────────────────────────────────────────────────

@dataclass
class DeviceInfo:
    """All observed state for a single 802.15.4 device."""
    pan_id:      int
    ext_addr:    bytes | None   # 8 bytes in wire order (reversed EUI-64)
    short_addr:  int | None
    first_seen:  float = field(default_factory=time.monotonic)
    last_seen:   float = field(default_factory=time.monotonic)
    channels:    set[int] = field(default_factory=set)
    frame_count: int = 0
    tx_count:    int = 0
    rx_count:    int = 0
    # Keep last 32 RSSI samples; average gives link-quality estimate
    rssi_samples: deque = field(default_factory=lambda: deque(maxlen=32))
    roles:       set[str] = field(default_factory=set)
    protocol:    str = "ieee802154"
    # Topology
    parent_short: int | None = None
    child_shorts: set[int] = field(default_factory=set)
    # From beacon (Thread/Zigbee)
    network_name:   str | None = None
    ext_pan_id:     bytes | None = None
    permit_joining: bool = False
    # From security header (plaintext frame counter)
    last_frame_counter: int | None = None

    @property
    def rssi_avg(self) -> float | None:
        return sum(self.rssi_samples) / len(self.rssi_samples) if self.rssi_samples else None

    @property
    def addr_str(self) -> str:
        if self.ext_addr:
            return self.ext_addr.hex()
        if self.short_addr is not None:
            return f"0x{self.short_addr:04x}"
        return "unknown"


# ── Per-network state ─────────────────────────────────────────────────────────

@dataclass
class NetworkInfo:
    """All observed state for one 802.15.4 PAN."""
    pan_id:          int
    ext_pan_id:      bytes | None = None
    protocol:        str = "ieee802154"
    name:            str | None = None   # Thread only
    version:         int | None = None   # Thread: 1-4 (1.0-1.3); Zigbee: nwkVersion
    stack_profile:   str | None = None   # Zigbee: "ZigBee" | "ZigBee Pro"
    channels:        set[int] = field(default_factory=set)
    coordinator_ext: bytes | None = None
    permit_joining:  bool = False
    frame_count:     int = 0
    # Internal device lookups (both dicts hold references to the same DeviceInfo objects)
    _by_ext:   dict[bytes, DeviceInfo] = field(default_factory=dict, repr=False)
    _by_short: dict[int, DeviceInfo]   = field(default_factory=dict, repr=False)

    @property
    def devices(self) -> list[DeviceInfo]:
        """Deduplicated list of all known devices on this PAN."""
        seen: set[int] = set()
        result: list[DeviceInfo] = []
        for d in (*self._by_ext.values(), *self._by_short.values()):
            if id(d) not in seen:
                seen.add(id(d))
                result.append(d)
        return result

    def get_or_create(self, ext_addr: bytes | None, short_addr: int | None) -> DeviceInfo:
        norm_short = short_addr if (short_addr is not None and short_addr < 0xFFF8) else None

        by_ext   = self._by_ext.get(ext_addr) if ext_addr else None
        by_short = self._by_short.get(norm_short) if norm_short is not None else None

        if by_ext is not None and by_short is not None and by_ext is not by_short:
            # Two separate records now known to be the same device — merge them.
            return self._merge(by_ext, by_short)

        if by_ext is not None:
            if norm_short is not None:
                if by_ext.short_addr is None:
                    by_ext.short_addr = norm_short
                self._by_short[norm_short] = by_ext
            return by_ext

        if by_short is not None:
            if ext_addr and by_short.ext_addr is None:
                by_short.ext_addr = ext_addr
                self._by_ext[ext_addr] = by_short
            return by_short

        d = DeviceInfo(pan_id=self.pan_id, ext_addr=ext_addr, short_addr=norm_short)
        if ext_addr:
            self._by_ext[ext_addr] = d
        if norm_short is not None:
            self._by_short[norm_short] = d
        return d

    def _merge(self, primary: DeviceInfo, other: DeviceInfo) -> DeviceInfo:
        """Fold `other` into `primary`; update all index entries to point at primary."""
        if primary.short_addr is None and other.short_addr is not None:
            primary.short_addr = other.short_addr
        if primary.ext_addr is None and other.ext_addr is not None:
            primary.ext_addr = other.ext_addr
        primary.channels       |= other.channels
        primary.roles          |= other.roles
        primary.child_shorts   |= other.child_shorts
        primary.frame_count    += other.frame_count
        primary.tx_count       += other.tx_count
        primary.rx_count       += other.rx_count
        primary.rssi_samples.extend(other.rssi_samples)
        primary.first_seen      = min(primary.first_seen, other.first_seen)
        primary.last_seen       = max(primary.last_seen,  other.last_seen)
        if primary.parent_short is None:
            primary.parent_short = other.parent_short
        if primary.network_name is None:
            primary.network_name = other.network_name
        if primary.ext_pan_id is None:
            primary.ext_pan_id = other.ext_pan_id
        primary.permit_joining = primary.permit_joining or other.permit_joining
        if primary.last_frame_counter is None:
            primary.last_frame_counter = other.last_frame_counter
        # Repoint all index entries
        if primary.ext_addr:
            self._by_ext[primary.ext_addr]   = primary
        if other.ext_addr:
            self._by_ext[other.ext_addr]     = primary
        if primary.short_addr is not None:
            self._by_short[primary.short_addr] = primary
        if other.short_addr is not None:
            self._by_short[other.short_addr]   = primary
        return primary

    def exists(self, ext_addr: bytes | None, short_addr: int | None) -> bool:
        if ext_addr and ext_addr in self._by_ext:
            return True
        norm_short = short_addr if (short_addr is not None and short_addr < 0xFFF8) else None
        return norm_short is not None and norm_short in self._by_short


# ── Events ────────────────────────────────────────────────────────────────────

@dataclass
class Event:
    kind:      str    # "new_network" | "new_device" | "topology" | "role"
    timestamp: float
    pan_id:    int
    device:    DeviceInfo | None = None
    detail:    str = ""


# ── Observer ──────────────────────────────────────────────────────────────────

class TopologyObserver:
    """
    Accumulates network/device state from a stream of CapturedFrames.

    Information derived at each layer:

    MAC layer (always visible, even in encrypted networks):
      • Device addresses (short and extended EUI-64)
      • PAN membership
      • Coordinator identification (PAN_COORDINATOR bit in beacon)
      • Parent-child links (CMD_DATA_REQUEST: src=child → dst=parent)
      • Joining events (CMD_ASSOC_REQUEST/RESPONSE)
      • Per-device RSSI statistics
      • Frame counter from security header (plaintext even when payload encrypted)

    Beacon payload (visible without keys):
      Thread: network name, XPAN ID, protocol version, joinable flag
      Zigbee: stack profile, protocol version, device depth, coordinator flag

    Thread MLE (plaintext Discovery frames only — no key needed):
      • Classifies unbeaconed Thread PANs by detecting 6LoWPAN + UDP 19788
      • Discovery Response → network name, XPAN ID, channel, joinable flag
      • Child ID Response → parent-child RLOC16 assignment

    Zigbee NWK header (always plaintext regardless of NWK security):
      • NWK src ≠ MAC src reveals relay/router nodes
      • Source route subframe → complete explicit relay path
      • Route Request → both endpoints of a sought path
      • Link Status broadcast → router's full neighbour table
      • Leave / Rejoin → device lifecycle events
      • Source route subframe → complete explicit relay path
      • Leave / Rejoin → device lifecycle events
    """

    def __init__(self) -> None:
        self.networks:       dict[int, NetworkInfo] = {}
        self._proto_registry = ProtocolRegistry()
        self._zbee_parser    = zigbee_nwk.ZigbeeNwkParser()
        self.total_frames:   int = 0
        self.channel_counts: dict[int, int] = {}
        self.events:         list[Event] = []

    # ── Public API ─────────────────────────────────────────────────────────────

    def on_frame(self, cap: CapturedFrame) -> list[Event]:
        """
        Process one captured frame.  Updates internal state and returns any
        new Events generated (empty list if nothing notable happened).
        """
        self.total_frames += 1
        self.channel_counts[cap.channel] = self.channel_counts.get(cap.channel, 0) + 1

        mac = parse_mac_header(cap.raw)
        if mac is None:
            return []

        new_events: list[Event] = []
        net = self._get_or_create_network(mac.pan_id, cap.channel, new_events)

        self._update_devices(mac, cap, net, new_events)

        if mac.frame_type == FRAME_TYPE_BEACON:
            self._handle_beacon(mac, cap, net, new_events)

        if mac.frame_type == FRAME_TYPE_CMD:
            self._handle_mac_cmd(mac, net, new_events)

        # NWK-layer analysis
        if mac.frame_type == FRAME_TYPE_DATA:
            proto = self._proto_registry.classify(mac.pan_id)

            # Thread MLE: plaintext MAC only.  Try on unclassified PANs too —
            # MLE Discovery is the primary way to identify Thread without a beacon.
            if not mac.security_enabled and proto in (PROTO_THREAD, PROTO_IEEE80215):
                tnwk = thread_nwk.parse(cap.raw, mac.payload_offset)
                if tnwk is not None:
                    self._handle_thread_nwk(mac, tnwk, net, new_events)
                    proto = PROTO_THREAD  # don't also try Zigbee on this frame

            # Zigbee NWK header is always plaintext regardless of NWK security.
            # Also try on unclassified PANs — a successful parse with a valid
            # protocol version is enough to classify the PAN as Zigbee.
            if proto in (PROTO_ZIGBEE, PROTO_IEEE80215):
                def _mac_lkp(short_addr: int) -> bytes | None:
                    d = net._by_short.get(short_addr)
                    return d.ext_addr if d else None
                znwk = self._zbee_parser.parse(cap.raw, mac.payload_offset, mac.pan_id, _mac_lkp)
                if znwk is not None:
                    self._handle_zigbee_nwk(mac, znwk, net, new_events)

        self.events.extend(new_events)
        return new_events

    def snapshot(self) -> dict:
        """Return a serialisable summary of all current observations."""
        return {
            "total_frames":  self.total_frames,
            "channel_counts": dict(sorted(self.channel_counts.items())),
            "networks": {
                f"0x{pan_id:04x}": _network_to_dict(net)
                for pan_id, net in sorted(self.networks.items())
                if pan_id != 0
            },
        }

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _get_or_create_network(self, pan_id: int, channel: int,
                                events: list[Event]) -> NetworkInfo:
        if pan_id not in self.networks:
            net = NetworkInfo(pan_id=pan_id)
            self.networks[pan_id] = net
            if pan_id != 0:
                events.append(Event(
                    kind="new_network", timestamp=time.monotonic(),
                    pan_id=pan_id, detail=f"PAN 0x{pan_id:04x} first seen on ch {channel}",
                ))
        net = self.networks[pan_id]
        net.channels.add(channel)
        net.frame_count += 1
        return net

    def _update_devices(self, mac: MacHeader, cap: CapturedFrame,
                        net: NetworkInfo, events: list[Event]) -> None:
        if mac.src.mode != ADDR_NONE:
            is_new = not net.exists(mac.src.ext, mac.src.short)
            dev = net.get_or_create(mac.src.ext, mac.src.short)
            dev.tx_count  += 1
            dev.frame_count += 1
            dev.last_seen  = time.monotonic()
            dev.channels.add(cap.channel)
            dev.rssi_samples.append(cap.rssi)
            dev.protocol   = self._proto_registry.classify(mac.pan_id)
            if mac.security and mac.security.frame_counter is not None:
                dev.last_frame_counter = mac.security.frame_counter
            if is_new and net.pan_id != 0:
                events.append(Event(
                    kind="new_device", timestamp=time.monotonic(),
                    pan_id=net.pan_id, device=dev,
                    detail=f"new device {dev.addr_str}  ch={cap.channel}  {cap.rssi} dBm",
                ))

        if mac.dst.mode != ADDR_NONE and not mac.dst.is_broadcast:
            dev = net.get_or_create(mac.dst.ext, mac.dst.short)
            dev.rx_count    += 1
            dev.frame_count += 1
            dev.last_seen    = time.monotonic()
            dev.channels.add(cap.channel)
            dev.protocol     = self._proto_registry.classify(mac.pan_id)

    def _handle_beacon(self, mac: MacHeader, cap: CapturedFrame,
                       net: NetworkInfo, events: list[Event]) -> None:
        # Strip 2-byte FCS appended by the NCP before the beacon payload
        payload = cap.raw[mac.payload_offset:len(cap.raw) - 2]

        proto = self._proto_registry.learn_from_beacon(mac.pan_id, payload)
        net.protocol = proto

        if mac.superframe_spec is not None and mac.src.mode != ADDR_NONE:
            dev = net.get_or_create(mac.src.ext, mac.src.short)
            if mac.superframe_spec & SF_PAN_COORDINATOR:
                if "coordinator" not in dev.roles:
                    dev.roles.add("coordinator")
                    net.coordinator_ext = mac.src.ext
                    events.append(Event(
                        kind="role", timestamp=time.monotonic(),
                        pan_id=net.pan_id, device=dev,
                        detail=f"coordinator: {dev.addr_str}",
                    ))
            else:
                dev.roles.add("router")
            if mac.superframe_spec & SF_ASSOC_PERMITTED:
                net.permit_joining   = True
                dev.permit_joining   = True

        if proto == PROTO_THREAD:
            parsed = _parse_thread_beacon(cap.raw, cap.channel, cap.rssi, cap.lqi)
            if parsed and mac.src.mode != ADDR_NONE:
                dev = net.get_or_create(mac.src.ext, mac.src.short)
                dev.network_name   = parsed.get("network_name") or dev.network_name
                dev.permit_joining = parsed.get("joinable", False)
                net.permit_joining = net.permit_joining or parsed.get("joinable", False)
                if parsed.get("ext_pan_id"):
                    xpan = bytes.fromhex(parsed["ext_pan_id"])
                    dev.ext_pan_id = xpan
                    net.ext_pan_id = xpan
                net.name = net.name or parsed.get("network_name")
                if net.version is None and parsed.get("version") is not None:
                    net.version = parsed["version"]

        elif proto == PROTO_ZIGBEE:
            parsed = _parse_zigbee_beacon(cap.raw, cap.channel, cap.rssi, cap.lqi)
            if parsed and mac.src.mode != ADDR_NONE:
                dev = net.get_or_create(mac.src.ext, mac.src.short)
                if parsed.get("router_capacity"):
                    dev.roles.add("router")
                elif not parsed.get("end_device_capacity"):
                    dev.roles.add("end_device")
                if parsed.get("device_depth") == 0:
                    dev.roles.add("coordinator")
                    net.coordinator_ext = mac.src.ext
                if parsed.get("ext_pan_id"):
                    xpan = bytes.fromhex(parsed["ext_pan_id"])
                    dev.ext_pan_id = xpan
                    net.ext_pan_id = xpan
                dev.permit_joining = parsed.get("permit_joining", False)
                net.permit_joining = parsed.get("permit_joining", False)
                if net.version is None and parsed.get("nwk_version") is not None:
                    net.version = parsed["nwk_version"]
                if net.stack_profile is None and parsed.get("stack_profile_name"):
                    net.stack_profile = parsed["stack_profile_name"]

    def _handle_mac_cmd(self, mac: MacHeader, net: NetworkInfo,
                        events: list[Event]) -> None:
        if mac.cmd_id == CMD_DATA_REQUEST:
            # End device polling its parent: src=child, dst=parent.
            # This is the most reliable MAC-layer signal for parent-child topology.
            if (mac.src.mode != ADDR_NONE and not mac.src.is_broadcast
                    and mac.dst.mode != ADDR_NONE and not mac.dst.is_broadcast):
                child  = net.get_or_create(mac.src.ext, mac.src.short)
                parent = net.get_or_create(mac.dst.ext, mac.dst.short)
                child.roles.add("end_device")
                parent.roles.add("router")
                parent_short = mac.dst.short
                if parent_short is not None and child.parent_short != parent_short:
                    child.parent_short = parent_short
                    if mac.src.short is not None:
                        parent.child_shorts.add(mac.src.short)
                    events.append(Event(
                        kind="topology", timestamp=time.monotonic(),
                        pan_id=net.pan_id, device=child,
                        detail=f"parent link: {child.addr_str} → {parent.addr_str}",
                    ))

        elif mac.cmd_id == CMD_ASSOC_REQUEST:
            if mac.src.mode != ADDR_NONE:
                dev = net.get_or_create(mac.src.ext, mac.src.short)
                dev.roles.add("end_device")   # may be promoted to router later
                if mac.dst.mode != ADDR_NONE and not mac.dst.is_broadcast:
                    parent = net.get_or_create(mac.dst.ext, mac.dst.short)
                    parent.roles.discard("end_device")
                    parent.roles.add("coordinator")

        elif mac.cmd_id == CMD_ASSOC_RESPONSE:
            if mac.src.mode != ADDR_NONE:
                dev = net.get_or_create(mac.src.ext, mac.src.short)
                dev.roles.discard("end_device")
                dev.roles.add("coordinator")

        elif mac.cmd_id == CMD_BEACON_REQUEST:
            if mac.src.mode != ADDR_NONE:
                dev = net.get_or_create(mac.src.ext, mac.src.short)
                dev.roles.add("scanner")

    def _handle_thread_nwk(self, mac: MacHeader, nwk: "thread_nwk.ThreadNwkFrame",
                           net: NetworkInfo, events: list[Event]) -> None:
        # Successfully parsed MLE → this PAN is Thread
        if net.protocol != PROTO_THREAD:
            net.protocol = PROTO_THREAD
            self._proto_registry.register(mac.pan_id, PROTO_THREAD)
            events.append(Event(
                kind="new_network", timestamp=time.monotonic(),
                pan_id=net.pan_id,
                detail=f"PAN 0x{net.pan_id:04x} identified as Thread via MLE",
            ))

        if mac.src.mode == ADDR_NONE:
            return
        dev = net.get_or_create(mac.src.ext, mac.src.short)
        dev.protocol = PROTO_THREAD

        # If the MLE TLV carries the sender's RLOC16, use it to merge any
        # existing DeviceInfo that was only known by short addr.
        if nwk.src_addr16 is not None and nwk.src_addr16 != dev.short_addr:
            dev = net.get_or_create(dev.ext_addr, nwk.src_addr16)

        if nwk.encrypted:
            dev.roles.add("router")   # only routers send encrypted MLE
            return

        # Plaintext MLE — extract network identity and roles
        cmd = nwk.mle_cmd
        if cmd in (thread_nwk.MLE_ADVERTISEMENT, thread_nwk.MLE_PARENT_RESPONSE,
                   thread_nwk.MLE_LINK_ACCEPT, thread_nwk.MLE_LINK_ACCEPT_AND_REQ):
            dev.roles.add("router")

        elif cmd in (thread_nwk.MLE_PARENT_REQUEST, thread_nwk.MLE_CHILD_UPDATE_REQ):
            dev.roles.add("end_device")

        elif cmd == thread_nwk.MLE_CHILD_ID_RESPONSE:
            dev.roles.add("router")
            # Response carries new short addr for the child
            if nwk.assigned_short is not None and mac.dst.short is not None:
                child = net.get_or_create(None, mac.dst.short)
                child.parent_short = mac.src.short
                child.roles.discard("router")
                child.roles.add("end_device")
                if mac.src.short is not None:
                    dev.child_shorts.add(mac.dst.short)
                events.append(Event(
                    kind="topology", timestamp=time.monotonic(),
                    pan_id=net.pan_id, device=child,
                    detail=f"Thread child link: {child.addr_str} → {dev.addr_str}",
                ))

        elif cmd == thread_nwk.MLE_DISCOVERY_RESPONSE:
            dev.roles.add("router")
            if nwk.ext_pan_id:
                dev.ext_pan_id = nwk.ext_pan_id
                net.ext_pan_id = nwk.ext_pan_id
            if nwk.network_name:
                dev.network_name = nwk.network_name
                net.name = net.name or nwk.network_name
            if nwk.channel:
                dev.channels.add(nwk.channel)
            dev.permit_joining = nwk.joinable
            net.permit_joining = net.permit_joining or nwk.joinable

    def _handle_zigbee_nwk(self, mac: MacHeader, nwk: zigbee_nwk.ZigbeeNwkFrame,
                           net: NetworkInfo, events: list[Event]) -> None:
        # Successful NWK parse → classify PAN as Zigbee if not already known
        if net.protocol != PROTO_ZIGBEE:
            net.protocol = PROTO_ZIGBEE
            self._proto_registry.register(mac.pan_id, PROTO_ZIGBEE)
            events.append(Event(
                kind="new_network", timestamp=time.monotonic(),
                pan_id=net.pan_id,
                detail=f"PAN 0x{net.pan_id:04x} identified as Zigbee via NWK header",
            ))

        # NWK header ext addresses: merge with any existing short-addr-only record.
        # These appear when FC bits 11/12 are set — common in route discovery and
        # source-routed frames.  Skip the Zigbee broadcast range (0xFFF8–0xFFFF).
        if nwk.src_short is not None and nwk.src_short < 0xFFF8:
            net.get_or_create(nwk.src_ext, nwk.src_short)
        if nwk.dst_short is not None and nwk.dst_short < 0xFFF8:
            net.get_or_create(nwk.dst_ext, nwk.dst_short)

        # If NWK src ≠ MAC src, the MAC src is a relay node
        if (mac.src.short is not None and nwk.src_short is not None
                and mac.src.short != nwk.src_short and nwk.src_short != 0xFFFF):
            relay = net.get_or_create(mac.src.ext, mac.src.short)
            relay.roles.add("router")

        # Source route subframe reveals the full relay path
        for relay_short in nwk.relay_path:
            relay = net.get_or_create(None, relay_short)
            relay.roles.add("router")
            relay.protocol = PROTO_ZIGBEE

        # NWK command analysis
        if nwk.cmd_id == zigbee_nwk.NWK_CMD_ROUTE_REQUEST and nwk.route_dst is not None:
            # Seeking a path to route_dst → both endpoints are known
            if nwk.src_short is not None:
                src_dev = net.get_or_create(None, nwk.src_short)
                src_dev.roles.add("router")
            dst_dev = net.get_or_create(None, nwk.route_dst)
            dst_dev.protocol = PROTO_ZIGBEE

        elif nwk.cmd_id == zigbee_nwk.NWK_CMD_ROUTE_RECORD:
            for addr in nwk.relay_addrs:
                relay = net.get_or_create(None, addr)
                relay.roles.add("router")
                relay.protocol = PROTO_ZIGBEE

        elif nwk.cmd_id == zigbee_nwk.NWK_CMD_LINK_STATUS:
            # Sender is broadcasting its neighbour table — invaluable for topology
            if mac.src.short is not None:
                router = net.get_or_create(mac.src.ext, mac.src.short)
                router.roles.add("router")
                for neighbor_short, inc, out in nwk.link_neighbors:
                    nbr = net.get_or_create(None, neighbor_short)
                    nbr.roles.add("router")
                    nbr.protocol = PROTO_ZIGBEE
                    if neighbor_short not in router.child_shorts:
                        router.child_shorts.add(neighbor_short)

        elif nwk.cmd_id == zigbee_nwk.NWK_CMD_LEAVE:
            if mac.src.short is not None:
                dev = net.get_or_create(mac.src.ext, mac.src.short)
                dev.roles.add("leaving")

        elif nwk.cmd_id in (zigbee_nwk.NWK_CMD_REJOIN_REQUEST,
                            zigbee_nwk.NWK_CMD_REJOIN_RESPONSE):
            if nwk.src_short is not None:
                dev = net.get_or_create(None, nwk.src_short)
                dev.roles.add("router" if nwk.cmd_id == zigbee_nwk.NWK_CMD_REJOIN_RESPONSE
                              else "end_device")
            if nwk.rejoin_short is not None:
                dev = net.get_or_create(None, nwk.rejoin_short)
                dev.roles.discard("end_device")
                dev.roles.add("router")


# ── Serialisation helpers ─────────────────────────────────────────────────────

def _network_to_dict(net: NetworkInfo) -> dict:
    return {
        "pan_id":         f"0x{net.pan_id:04x}",
        "ext_pan_id":     net.ext_pan_id.hex() if net.ext_pan_id else None,
        "protocol":       net.protocol,
        "name":           net.name,
        "version":        net.version,
        "stack_profile":  net.stack_profile,
        "channels":       sorted(net.channels),
        "permit_joining": net.permit_joining,
        "frame_count":    net.frame_count,
        "coordinator":    net.coordinator_ext.hex() if net.coordinator_ext else None,
        "devices":        [_device_to_dict(d) for d in sorted(
                              net.devices,
                              key=lambda d: (d.short_addr or 0xFFFF, d.ext_addr or b""),
                          )],
    }


def _device_to_dict(d: DeviceInfo) -> dict:
    return {
        "ext_addr":     d.ext_addr.hex() if d.ext_addr else None,
        "short_addr":   f"0x{d.short_addr:04x}" if d.short_addr is not None else None,
        "roles":        sorted(d.roles),
        "protocol":     d.protocol,
        "channels":     sorted(d.channels),
        "rssi_avg":     round(d.rssi_avg, 1) if d.rssi_avg is not None else None,
        "frame_count":  d.frame_count,
        "tx":           d.tx_count,
        "rx":           d.rx_count,
        "parent_short": f"0x{d.parent_short:04x}" if d.parent_short is not None else None,
        "children":     [f"0x{c:04x}" for c in sorted(d.child_shorts)],
        "permit_joining":       d.permit_joining,
        "network_name":         d.network_name,
        "last_frame_counter":   d.last_frame_counter,
    }
