"""
zigbee_nwk.py — Zigbee NWK header parser.

The Zigbee NWK header immediately follows the 802.15.4 MAC payload and is
always in plaintext even in networks that use NWK or APS-layer security.
This makes Zigbee significantly more observable passively than Thread.

Wire format
───────────
  FC          2B   frame_type[1:0] | proto_ver[5:2] | discover_route[7:6]
                   | multicast[8] | security[9] | src_route[10]
                   | dst_ext_present[11] | src_ext_present[12]
  Dst short   2B   (always present)
  Src short   2B   (always present)
  Radius      1B   hop count (decremented at each relay)
  Seq         1B   per-source sequence number
  Dst ext     8B   (if FC bit 11)
  Src ext     8B   (if FC bit 12)
  Mcast ctrl  1B   (if FC multicast bit)
  Src route subframe (if FC bit 10):
    relay_count  1B
    relay_index  1B
    relay_list   relay_count × 2B   ← full explicit path
  NWK security header (if FC bit 9):
    sec_ctrl   1B   [SecurityLevel:3 | KeyIDMode:2 | ExtNonce:1 | reserved:2]
    frame_ctr  4B
    src_addr   8B   (if sec_ctrl ExtNonce bit set)
    key_id     0/1/5/9B (by KeyIDMode 0/1/2/3)
  NWK payload (encrypted if security set, or plaintext NWK command)

What is readable without a network key
───────────────────────────────────────
  • dst_short / src_short — NWK-layer endpoints; comparing with MAC src/dst
    reveals intermediate relay nodes
  • radius — hop count from origin; reveals minimum network diameter
  • relay_path — full explicit source-routing path (each relay node address)
  • NWK command ID (cmd_id) for frames where NWK security is not applied
    (older Zigbee PRO deployments, rejoin requests sent before keying)

Key plaintext NWK commands
───────────────────────────
  Route Request  (0x01): broadcast; src seeking path to route_dst
  Route Reply    (0x02): unicast; confirms route to originator
  Network Status (0x03): link failure / no routing capacity / etc.
  Leave          (0x04): device departing network
  Route Record   (0x05): relay path carried before source-routed data
  Rejoin Request (0x06): device re-attaching; parent in MAC dst
  Rejoin Response(0x07): new short address assigned to rejoiner
  Link Status    (0x08): periodic broadcast of router's neighbour table;
                         richest single source of topology data
"""

import struct
from collections.abc import Callable
from dataclasses import dataclass, field

# ── Frame types ───────────────────────────────────────────────────────────────

NWK_TYPE_DATA      = 0x00
NWK_TYPE_CMD       = 0x01
NWK_TYPE_INTER_PAN = 0x03

# ── NWK command identifiers ───────────────────────────────────────────────────

NWK_CMD_ROUTE_REQUEST   = 0x01
NWK_CMD_ROUTE_REPLY     = 0x02
NWK_CMD_NETWORK_STATUS  = 0x03
NWK_CMD_LEAVE           = 0x04
NWK_CMD_ROUTE_RECORD    = 0x05
NWK_CMD_REJOIN_REQUEST  = 0x06
NWK_CMD_REJOIN_RESPONSE = 0x07
NWK_CMD_LINK_STATUS     = 0x08
NWK_CMD_NETWORK_REPORT  = 0x09
NWK_CMD_NETWORK_UPDATE  = 0x0a
NWK_CMD_ED_TIMEOUT_REQ  = 0x0b
NWK_CMD_ED_TIMEOUT_RSP  = 0x0c

NWK_CMD_NAMES = {
    0x01: "route_req",    0x02: "route_reply",    0x03: "nwk_status",
    0x04: "leave",        0x05: "route_record",   0x06: "rejoin_req",
    0x07: "rejoin_rsp",   0x08: "link_status",    0x09: "nwk_report",
    0x0a: "nwk_update",   0x0b: "ed_timeout_req", 0x0c: "ed_timeout_rsp",
}

_BROADCAST_SHORTS = {0xFFFF, 0xFFFE, 0xFFFD, 0xFFFC, 0xFFFB}

# ── Result type ───────────────────────────────────────────────────────────────

@dataclass
class ZigbeeNwkFrame:
    frame_type:    int
    proto_version: int
    security:      bool
    dst_short:     int | None = None
    src_short:     int | None = None
    radius:        int | None = None
    seq:           int | None = None
    dst_ext:       bytes | None = None   # 8 bytes, wire order
    src_ext:       bytes | None = None
    dst_ext_inferred: bool = False       # True when ext addr came from map, not the frame
    src_ext_inferred: bool = False
    relay_path:    list[int] = field(default_factory=list)  # short addrs, src-routed path
    cmd_id:        int | None = None
    cmd_name:      str | None = None
    # Route Request / Route Record specifics
    route_dst:     int | None = None     # target address being sought (Route Request)
    relay_addrs:   list[int] = field(default_factory=list)  # from Route Record subframe
    # Link Status neighbour entries
    link_neighbors: list[tuple[int, int, int]] = field(default_factory=list)
    #  each: (neighbor_short_addr, incoming_cost, outgoing_cost)
    # Rejoin Response: new short address assigned
    rejoin_short:  int | None = None


# ── NWK security header skip ──────────────────────────────────────────────────

def _skip_nwk_security(frame: bytes, offset: int) -> int | None:
    """
    Skip the NWK security header; return offset of first encrypted payload byte.
    Returns None if the frame is too short.
    """
    if len(frame) <= offset:
        return None
    sec_ctrl    = frame[offset]; offset += 1
    key_id_mode = (sec_ctrl >> 3) & 0x03
    ext_nonce   = bool(sec_ctrl & 0x20)
    offset += 4                           # frame counter (always 4 bytes)
    if ext_nonce:
        offset += 8                       # source extended address
    offset += (0, 1, 5, 9)[key_id_mode]  # key identifier field
    return offset if offset <= len(frame) else None


# ── Parser ────────────────────────────────────────────────────────────────────

class ZigbeeNwkParser:
    """
    Zigbee NWK-layer parser.

    Stateless — extended address inference is delegated entirely to the
    mac_lookup callback supplied by the caller, which should look up the
    caller's own address store (e.g. NetworkInfo._by_short).  No internal
    map is maintained; the caller's store is authoritative.
    """

    def parse(self, frame: bytes, payload_offset: int, pan_id: int,
              mac_lookup: Callable[[int], bytes | None] | None = None,
              ) -> 'ZigbeeNwkFrame | None':
        """
        Parse the Zigbee NWK header from a raw 802.15.4 frame.

        payload_offset must point to the first byte of the NWK header (i.e.
        mac.payload_offset).  pan_id is accepted for API compatibility but is
        not used internally; address scope is enforced by the caller passing a
        PAN-scoped mac_lookup.  mac_lookup(short_addr) → ext_addr | None
        supplies extended addresses learned at the MAC layer.

        Returns None if the frame does not look like a valid Zigbee NWK frame
        (wrong protocol version or frame too short).
        """
        if len(frame) < payload_offset + 8:
            return None

        fc = struct.unpack_from('<H', frame, payload_offset)[0]
        frame_type    =  fc        & 0x03
        proto_version = (fc >>  2) & 0x0F
        multicast     = bool(fc & 0x0100)
        security      = bool(fc & 0x0200)
        src_route     = bool(fc & 0x0400)
        dst_ext_flag  = bool(fc & 0x0800)
        src_ext_flag  = bool(fc & 0x1000)

        # ZigBee uses protocol version 2 (ZigBee 2006+) or 3 (ZigBee Pro 2015+)
        if proto_version not in (1, 2):
            return None

        offset = payload_offset + 2

        if len(frame) < offset + 4:
            return None
        dst_short = struct.unpack_from('<H', frame, offset)[0]; offset += 2
        src_short = struct.unpack_from('<H', frame, offset)[0]; offset += 2

        if len(frame) < offset + 2:
            return None
        radius = frame[offset]; offset += 1
        seq    = frame[offset]; offset += 1

        # Pre-infer ext addresses from caller's store; overridden below when present in frame.
        def _lkp(short: int) -> bytes | None:
            return mac_lookup(short) if (mac_lookup and short not in _BROADCAST_SHORTS) else None

        dst_ext = _lkp(dst_short)
        dst_ext_inferred = dst_ext is not None
        src_ext = _lkp(src_short)
        src_ext_inferred = src_ext is not None

        # Optional destination extended address
        if dst_ext_flag:
            if len(frame) < offset + 8:
                return ZigbeeNwkFrame(frame_type=frame_type, proto_version=proto_version,
                                      security=security, dst_short=dst_short,
                                      src_short=src_short, radius=radius, seq=seq,
                                      dst_ext=dst_ext, dst_ext_inferred=dst_ext_inferred,
                                      src_ext=src_ext, src_ext_inferred=src_ext_inferred)
            dst_ext = frame[offset:offset + 8]; offset += 8
            dst_ext_inferred = False

        # Optional source extended address
        if src_ext_flag:
            if len(frame) < offset + 8:
                return ZigbeeNwkFrame(frame_type=frame_type, proto_version=proto_version,
                                      security=security, dst_short=dst_short,
                                      src_short=src_short, radius=radius, seq=seq,
                                      dst_ext=dst_ext, dst_ext_inferred=dst_ext_inferred,
                                      src_ext=src_ext, src_ext_inferred=src_ext_inferred)
            src_ext = frame[offset:offset + 8]; offset += 8
            src_ext_inferred = False

        # Optional multicast control byte
        if multicast:
            if len(frame) <= offset:
                return ZigbeeNwkFrame(frame_type=frame_type, proto_version=proto_version,
                                      security=security, dst_short=dst_short,
                                      src_short=src_short, radius=radius, seq=seq,
                                      dst_ext=dst_ext, dst_ext_inferred=dst_ext_inferred,
                                      src_ext=src_ext, src_ext_inferred=src_ext_inferred)
            offset += 1

        # Source route subframe: relay_count + relay_index + relay_list
        relay_path: list[int] = []
        if src_route:
            if len(frame) >= offset + 2:
                relay_count = frame[offset]; offset += 2
                for _ in range(relay_count):
                    if len(frame) < offset + 2:
                        break
                    relay_path.append(struct.unpack_from('<H', frame, offset)[0])
                    offset += 2

        # NWK security header (if FC bit 9)
        if security:
            _skip_nwk_security(frame, offset)
            return ZigbeeNwkFrame(
                frame_type=frame_type, proto_version=proto_version, security=security,
                dst_short=dst_short, src_short=src_short, radius=radius, seq=seq,
                dst_ext=dst_ext, dst_ext_inferred=dst_ext_inferred,
                src_ext=src_ext, src_ext_inferred=src_ext_inferred,
                relay_path=relay_path,
            )

        # ── Plaintext NWK payload ─────────────────────────────────────────────────
        if frame_type != NWK_TYPE_CMD or len(frame) <= offset:
            return ZigbeeNwkFrame(
                frame_type=frame_type, proto_version=proto_version, security=security,
                dst_short=dst_short, src_short=src_short, radius=radius, seq=seq,
                dst_ext=dst_ext, dst_ext_inferred=dst_ext_inferred,
                src_ext=src_ext, src_ext_inferred=src_ext_inferred,
                relay_path=relay_path,
            )

        cmd_id = frame[offset]; offset += 1
        cmd_name = NWK_CMD_NAMES.get(cmd_id)

        route_dst:    int | None = None
        relay_addrs:  list[int] = []
        link_neighbors: list[tuple[int, int, int]] = []
        rejoin_short: int | None = None

        if cmd_id == NWK_CMD_ROUTE_REQUEST:
            # options(1B) + route_req_id(1B) + dst_addr(2B) + path_cost(1B)
            if len(frame) >= offset + 4:
                route_dst = struct.unpack_from('<H', frame, offset + 2)[0]

        elif cmd_id == NWK_CMD_ROUTE_RECORD:
            # relay_count(1B) + relay_list(relay_count × 2B)
            if len(frame) > offset:
                count = frame[offset]; offset += 1
                for _ in range(count):
                    if len(frame) < offset + 2: break
                    relay_addrs.append(struct.unpack_from('<H', frame, offset)[0])
                    offset += 2

        elif cmd_id == NWK_CMD_LINK_STATUS:
            # options(1B) — bits [4:0] = entry count, bit 5 = first frame, bit 6 = last
            if len(frame) > offset:
                count = frame[offset] & 0x1F; offset += 1
                for _ in range(count):
                    if len(frame) < offset + 3: break
                    neighbor = struct.unpack_from('<H', frame, offset)[0]; offset += 2
                    link_byte = frame[offset]; offset += 1
                    incoming = link_byte & 0x07
                    outgoing = (link_byte >> 4) & 0x07
                    link_neighbors.append((neighbor, incoming, outgoing))

        elif cmd_id == NWK_CMD_REJOIN_RESPONSE:
            # new_short_addr(2B) + status(1B)
            if len(frame) >= offset + 2:
                rejoin_short = struct.unpack_from('<H', frame, offset)[0]

        return ZigbeeNwkFrame(
            frame_type=frame_type, proto_version=proto_version, security=security,
            dst_short=dst_short, src_short=src_short, radius=radius, seq=seq,
            dst_ext=dst_ext, dst_ext_inferred=dst_ext_inferred,
            src_ext=src_ext, src_ext_inferred=src_ext_inferred,
            relay_path=relay_path,
            cmd_id=cmd_id, cmd_name=cmd_name,
            route_dst=route_dst, relay_addrs=relay_addrs,
            link_neighbors=link_neighbors, rejoin_short=rejoin_short,
        )
