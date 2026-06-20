"""
mac.py — Full IEEE 802.15.4 MAC header parser for all frame types.

Extends the beacon-only parsing in hardware/ieee802154.py to cover data, ack,
and command frames so the passive scanner can extract addressing and topology
information from every received frame, not just beacons.
"""

import struct
from dataclasses import dataclass

# ── Frame types (FC bits [2:0]) ───────────────────────────────────────────────

FRAME_TYPE_BEACON       = 0
FRAME_TYPE_DATA         = 1
FRAME_TYPE_ACK          = 2
FRAME_TYPE_CMD          = 3
FRAME_TYPE_MULTIPURPOSE = 5
FRAME_TYPE_FRAGMENT     = 6
FRAME_TYPE_EXTENDED     = 7

FRAME_TYPE_NAMES = {
    0: "beacon", 1: "data", 2: "ack", 3: "cmd",
    5: "multipurpose", 6: "fragment", 7: "extended",
}

# ── MAC command IDs (IEEE 802.15.4-2011 Table 82) ─────────────────────────────

CMD_ASSOC_REQUEST   = 0x01   # joining device → coordinator/router
CMD_ASSOC_RESPONSE  = 0x02   # coordinator/router → new device (assigns short addr)
CMD_DISASSOC_NOTIFY = 0x03
CMD_DATA_REQUEST    = 0x04   # end device polls its parent (key for topology)
CMD_PAN_ID_CONFLICT = 0x05
CMD_ORPHAN_NOTIFY   = 0x06
CMD_BEACON_REQUEST  = 0x07   # broadcast; reveals an active scanner
CMD_COORD_REALIGN   = 0x08
CMD_GTS_REQUEST     = 0x09

CMD_NAMES = {
    0x01: "assoc_req",    0x02: "assoc_rsp",
    0x03: "disassoc",     0x04: "data_req",
    0x05: "pan_conflict", 0x06: "orphan",
    0x07: "beacon_req",   0x08: "coord_realign",
    0x09: "gts_req",
}

# ── Addressing modes (FC bits [11:10] dst, [15:14] src) ───────────────────────

ADDR_NONE  = 0
ADDR_SHORT = 2
ADDR_EXT   = 3

BROADCAST_SHORT = 0xFFFF
BROADCAST_PAN   = 0xFFFF

# ── Beacon superframe-spec bits ───────────────────────────────────────────────

SF_PAN_COORDINATOR = 0x4000   # bit 14 — sender is PAN coordinator
SF_ASSOC_PERMITTED = 0x8000   # bit 15 — permit joining / association


# ── Data classes ─────────────────────────────────────────────────────────────

@dataclass
class MacAddr:
    mode:  int
    short: int | None = None
    ext:   bytes | None = None  # 8 raw bytes in wire order (reversed EUI-64)

    def __str__(self) -> str:
        if self.mode == ADDR_EXT and self.ext:
            return self.ext.hex()
        if self.mode == ADDR_SHORT and self.short is not None:
            return f"0x{self.short:04x}"
        return "none"

    @property
    def is_broadcast(self) -> bool:
        # 0xFFF8–0xFFFF: IEEE 802.15.4 broadcast (0xFFFF) + Zigbee group/reserved range
        return self.mode == ADDR_SHORT and self.short is not None and self.short >= 0xFFF8


@dataclass
class SecurityHeader:
    level:         int
    key_id_mode:   int
    frame_counter: int | None   # None when suppressed (802.15.4-2015+)
    key_id:        bytes | None


@dataclass
class MacHeader:
    frame_type:       int
    security_enabled: bool
    frame_pending:    bool
    ack_request:      bool
    pan_compression:  bool
    frame_version:    int          # 0=2003, 1=2006, 2=2015
    seq:              int | None   # None when sequence suppressed (802.15.4-2015+)
    src:              MacAddr
    dst:              MacAddr
    src_pan:          int | None
    dst_pan:          int | None
    pan_id:           int          # effective PAN: src_pan ?? dst_pan, 0 if broadcast/absent
    security:         SecurityHeader | None
    cmd_id:           int | None   # CMD frames only
    payload_offset:   int          # first byte after complete MAC header
    superframe_spec:  int | None = None  # beacon frames only

    @property
    def frame_type_name(self) -> str:
        return FRAME_TYPE_NAMES.get(self.frame_type, f"type{self.frame_type}")

    @property
    def cmd_name(self) -> str | None:
        if self.cmd_id is None:
            return None
        return CMD_NAMES.get(self.cmd_id, f"cmd0x{self.cmd_id:02x}")


# ── Parser ────────────────────────────────────────────────────────────────────

def parse_mac_header(frame: bytes) -> MacHeader | None:
    """
    Parse the IEEE 802.15.4 MAC header from any frame type.

    Returns None if the frame is too short or structurally invalid.
    payload_offset points past the complete MAC header (including Security
    Header when present, SuperframeSpec/GTS/PendingAddr for beacons, and the
    command ID byte for CMD frames).

    Extended addresses are stored in wire order (little-endian, i.e. reversed
    relative to canonical EUI-64), matching the convention in ieee802154.py.
    """
    if len(frame) < 3:
        return None

    fc = struct.unpack_from('<H', frame, 0)[0]
    frame_type      = fc & 0x0007
    security_en     = bool(fc & 0x0008)
    frame_pending   = bool(fc & 0x0010)
    ack_request     = bool(fc & 0x0020)
    pan_compression = bool(fc & 0x0040)
    frame_version   = (fc >> 12) & 0x03
    dst_mode        = (fc >> 10) & 0x03
    src_mode        = (fc >> 14) & 0x03

    seq = frame[2]
    offset = 3

    # ACK frames carry no addressing — just type, frame_pending, and seq
    if frame_type == FRAME_TYPE_ACK:
        return MacHeader(
            frame_type=frame_type, security_enabled=False,
            frame_pending=frame_pending, ack_request=False,
            pan_compression=False, frame_version=frame_version,
            seq=seq,
            src=MacAddr(ADDR_NONE), dst=MacAddr(ADDR_NONE),
            src_pan=None, dst_pan=None, pan_id=0,
            security=None, cmd_id=None, payload_offset=3,
        )

    # ── Destination ───────────────────────────────────────────────────────────
    dst_pan: int | None = None
    dst = MacAddr(dst_mode)
    if dst_mode != ADDR_NONE:
        if len(frame) < offset + 2:
            return None
        dst_pan = struct.unpack_from('<H', frame, offset)[0]; offset += 2
        if dst_mode == ADDR_SHORT:
            if len(frame) < offset + 2:
                return None
            dst.short = struct.unpack_from('<H', frame, offset)[0]; offset += 2
        elif dst_mode == ADDR_EXT:
            if len(frame) < offset + 8:
                return None
            dst.ext = frame[offset:offset + 8]; offset += 8

    # ── Source ────────────────────────────────────────────────────────────────
    src_pan: int | None = None
    src = MacAddr(src_mode)
    if src_mode != ADDR_NONE:
        if pan_compression and dst_mode != ADDR_NONE:
            src_pan = dst_pan   # PAN ID compressed — same as dst
        else:
            if len(frame) < offset + 2:
                return None
            src_pan = struct.unpack_from('<H', frame, offset)[0]; offset += 2
        if src_mode == ADDR_SHORT:
            if len(frame) < offset + 2:
                return None
            src.short = struct.unpack_from('<H', frame, offset)[0]; offset += 2
        elif src_mode == ADDR_EXT:
            if len(frame) < offset + 8:
                return None
            src.ext = frame[offset:offset + 8]; offset += 8

    # Effective PAN: prefer src, fall back to dst, treat broadcast as "unknown"
    raw_pan = src_pan if src_pan is not None else dst_pan
    pan_id  = 0 if (raw_pan is None or raw_pan == BROADCAST_PAN) else raw_pan

    # ── Security header (if FC bit 3 set) ────────────────────────────────────
    security: SecurityHeader | None = None
    if security_en:
        if len(frame) < offset + 1:
            return None
        sec_ctrl      = frame[offset]; offset += 1
        level         = sec_ctrl & 0x07
        key_id_mode   = (sec_ctrl >> 3) & 0x03
        fc_suppressed = bool(sec_ctrl & 0x20)   # 802.15.4-2015 ASN-in-Nonce flag

        frame_counter: int | None = None
        if not fc_suppressed:
            if len(frame) < offset + 4:
                return None
            frame_counter = struct.unpack_from('<I', frame, offset)[0]; offset += 4

        key_id_len = [0, 1, 5, 9][key_id_mode]
        key_id: bytes | None = None
        if key_id_len:
            if len(frame) < offset + key_id_len:
                return None
            key_id = frame[offset:offset + key_id_len]; offset += key_id_len

        security = SecurityHeader(level=level, key_id_mode=key_id_mode,
                                  frame_counter=frame_counter, key_id=key_id)

    # ── Beacon: consume SuperframeSpec + GTS + PendingAddr ───────────────────
    superframe_spec: int | None = None
    if frame_type == FRAME_TYPE_BEACON:
        if len(frame) < offset + 4:
            return None
        superframe_spec = struct.unpack_from('<H', frame, offset)[0]; offset += 2
        gts_spec = frame[offset]; offset += 1
        gts_count = gts_spec & 0x07
        if gts_count:
            offset += 1 + gts_count * 3   # GTS Directions(1) + GTS List entries
        if len(frame) < offset + 1:
            return None
        pending = frame[offset]; offset += 1
        offset += (pending & 0x07) * 2 + ((pending >> 4) & 0x07) * 8

    # ── CMD: first payload byte is the command ID ────────────────────────────
    cmd_id: int | None = None
    if frame_type == FRAME_TYPE_CMD:
        if len(frame) <= offset:
            return None
        cmd_id = frame[offset]; offset += 1

    return MacHeader(
        frame_type=frame_type, security_enabled=security_en,
        frame_pending=frame_pending, ack_request=ack_request,
        pan_compression=pan_compression, frame_version=frame_version,
        seq=seq, src=src, dst=dst, src_pan=src_pan, dst_pan=dst_pan,
        pan_id=pan_id, security=security, cmd_id=cmd_id,
        payload_offset=offset, superframe_spec=superframe_spec,
    )
