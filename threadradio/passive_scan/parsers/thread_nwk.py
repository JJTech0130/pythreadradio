"""
thread_nwk.py — Thread MLE frame parser over 6LoWPAN / RFC 6282 IPHC.

Thread data frames are 6LoWPAN-compressed IPv6 → UDP → MLE.  Most MLE
traffic is MAC-secured (payload encrypted), but MLE Discovery Request and
Response are sent in plaintext.  Those two frame types are the primary way
to identify and characterise a Thread network without a network key.

Plaintext MLE frames (MAC security_enabled = False):
  MLE Discovery Request  (0x10) — broadcast; reveals a device is searching
  MLE Discovery Response (0x11) — unicast; contains network name, XPAN ID,
                                   channel, version, steering data

Encrypted MLE frames (MAC security_enabled = True):
  We can detect that a frame IS MLE (via 6LoWPAN + UDP 19788) and identify
  the command type only when the MLE Security Suite byte = 0xFF (secured)
  is followed by a recognisable command byte, which for Thread uses
  AES-CCM* and is never in the clear.  For encrypted frames we return a
  ThreadNwkFrame with encrypted=True and no other fields.
"""

import struct
from dataclasses import dataclass

_MLE_PORT = 19788   # 0x4D4C — both src and dst port for MLE

# ── MLE command types ─────────────────────────────────────────────────────────

MLE_LINK_REQUEST        = 0x00
MLE_LINK_ACCEPT         = 0x01
MLE_LINK_ACCEPT_AND_REQ = 0x02
MLE_LINK_REJECT         = 0x03
MLE_ADVERTISEMENT       = 0x04
MLE_UPDATE              = 0x05
MLE_UPDATE_REQUEST      = 0x06
MLE_DATA_REQUEST        = 0x07
MLE_DATA_RESPONSE       = 0x08
MLE_PARENT_REQUEST      = 0x09
MLE_PARENT_RESPONSE     = 0x0a
MLE_CHILD_ID_REQUEST    = 0x0b
MLE_CHILD_ID_RESPONSE   = 0x0c
MLE_CHILD_UPDATE_REQ    = 0x0d
MLE_CHILD_UPDATE_RSP    = 0x0e
MLE_ANNOUNCE            = 0x0f
MLE_DISCOVERY_REQUEST   = 0x10
MLE_DISCOVERY_RESPONSE  = 0x11

MLE_NAMES = {
    0x00: "link_req",      0x01: "link_accept",    0x02: "link_accept_req",
    0x03: "link_reject",   0x04: "advertisement",  0x05: "update",
    0x06: "update_req",    0x07: "data_req",       0x08: "data_rsp",
    0x09: "parent_req",    0x0a: "parent_rsp",     0x0b: "child_id_req",
    0x0c: "child_id_rsp",  0x0d: "child_upd_req",  0x0e: "child_upd_rsp",
    0x0f: "announce",      0x10: "discovery_req",  0x11: "discovery_rsp",
}

# ── MLE TLV types ─────────────────────────────────────────────────────────────

_TLV_SRC_ADDRESS  = 0    # RLOC16 of sender (2B LE)
_TLV_MODE         = 1    # device capability flags (1B)
_TLV_ADDRESS16    = 8    # short address assigned to child (2B LE)
_TLV_CHANNEL      = 18   # ChannelPage(1B) + Channel(2B LE)
_TLV_PAN_ID       = 19   # PAN ID (2B LE)
_TLV_DISCOVERY    = 14   # Thread Discovery (contains sub-TLVs below)

# Thread Discovery sub-TLV types (inside _TLV_DISCOVERY)
_DTLV_VERSION     = 0    # 2B LE
_DTLV_XPAN_ID     = 1    # 8B
_DTLV_NWK_NAME    = 2    # 0-16B UTF-8
_DTLV_STEERING    = 3    # variable; all-zeros = not joinable
_DTLV_JOINER_PORT = 4    # 2B LE
_DTLV_COMM_PORT   = 5    # 2B LE
_DTLV_SCAN_MASK   = 7    # 1B (bit7=router, bit6=end-device)


# ── Result type ───────────────────────────────────────────────────────────────

@dataclass
class ThreadNwkFrame:
    mle_cmd:        int | None = None
    mle_name:       str | None = None
    encrypted:      bool = True
    # Populated for plaintext Discovery frames
    channel:        int | None = None
    pan_id:         int | None = None
    ext_pan_id:     bytes | None = None   # 8 bytes
    network_name:   str | None = None
    version:        int | None = None
    joinable:       bool = False
    # From other plaintext frames
    src_addr16:     int | None = None     # RLOC16 from TLV_SRC_ADDRESS
    assigned_short: int | None = None     # RLOC16 assigned to child (Child ID Rsp)


# ── 6LoWPAN IPHC skip (RFC 6282) ─────────────────────────────────────────────

def _iphc_skip(frame: bytes, offset: int) -> tuple[int, int | None] | None:
    """
    Skip the 2-byte IPHC header (plus optional inline fields).

    Returns (next_offset, nh_value) where nh_value is the IPv6 Next Header
    if encoded inline, or None if NH is compressed (NHC follows).
    Returns None if the dispatch is not IPHC or the frame is too short.
    """
    if len(frame) < offset + 2:
        return None
    b1 = frame[offset]; b2 = frame[offset + 1]
    if (b1 >> 5) != 0b011:      # IPHC dispatch is 011 in bits [7:5]
        return None

    tf   = (b1 >> 3) & 0x03    # Traffic Class / Flow Label compression
    nh   = (b1 >> 2) & 0x01    # Next Header: 0=inline, 1=NHC
    hlim =  b1       & 0x03    # Hop Limit: 0=inline, 1=1, 2=64, 3=255
    cid  = (b2 >> 7) & 0x01    # Context ID extension byte present
    sac  = (b2 >> 6) & 0x01    # Source: 0=stateless, 1=stateful
    sam  = (b2 >> 4) & 0x03    # Source address mode
    m    = (b2 >> 3) & 0x01    # Destination is multicast
    dac  = (b2 >> 2) & 0x01    # Destination: 0=stateless, 1=stateful
    dam  =  b2       & 0x03    # Destination address mode

    offset += 2
    if cid: offset += 1         # optional Context ID extension byte

    offset += (4, 3, 1, 0)[tf]  # inline TC/FL bytes

    nh_val: int | None = None
    if not nh:
        if len(frame) <= offset: return None
        nh_val = frame[offset]; offset += 1

    if hlim == 0: offset += 1   # explicit hop limit

    # Source address inline bytes
    offset += ((16, 8, 2, 0)[sam] if sac == 0 else (0, 8, 2, 0)[sam])

    # Destination address inline bytes
    if not m:
        offset += ((16, 8, 2, 0)[dam] if dac == 0 else (0, 8, 2, 0)[dam])
    else:
        # Multicast: DAM selects inline byte count (RFC 6282 Table 10)
        offset += ((16, 6, 4, 1)[dam] if dac == 0 else (6, 0, 0, 0)[dam])

    if offset > len(frame): return None
    return offset, nh_val


# ── NHC UDP skip (RFC 6282 §4.3) ─────────────────────────────────────────────

def _nhc_udp_skip(frame: bytes, offset: int) -> tuple[int, int, int] | None:
    """
    Parse an NHC-encoded UDP header.

    Returns (next_offset, src_port, dst_port) or None.
    """
    if len(frame) <= offset: return None
    nhc = frame[offset]; offset += 1
    if (nhc >> 3) != 0b11110:   # NHC UDP dispatch 0b11110CPP
        return None

    c = (nhc >> 2) & 0x01       # checksum: 0=inline, 1=elided
    p =  nhc       & 0x03       # port compression

    src_port = dst_port = 0
    if p == 0b00:
        if len(frame) < offset + 4: return None
        src_port = struct.unpack_from('>H', frame, offset)[0]; offset += 2
        dst_port = struct.unpack_from('>H', frame, offset)[0]; offset += 2
    elif p == 0b01:
        if len(frame) < offset + 3: return None
        src_port = struct.unpack_from('>H', frame, offset)[0]; offset += 2
        dst_port = 0xF000 | frame[offset]; offset += 1
    elif p == 0b10:
        if len(frame) < offset + 3: return None
        src_port = 0xF000 | frame[offset]; offset += 1
        dst_port = struct.unpack_from('>H', frame, offset)[0]; offset += 2
    elif p == 0b11:
        if len(frame) < offset + 1: return None
        b = frame[offset]; offset += 1
        src_port = 0xF0B0 | (b >> 4)
        dst_port = 0xF0B0 | (b & 0x0F)

    if not c: offset += 2       # inline checksum
    return offset, src_port, dst_port


# ── MLE TLV parsing ───────────────────────────────────────────────────────────

def _parse_discovery_tlv(data: bytes, result: ThreadNwkFrame) -> None:
    """Parse Thread Discovery sub-TLVs from the value of a _TLV_DISCOVERY TLV."""
    offset = 0
    while offset + 2 <= len(data):
        t = data[offset]; offset += 1
        l = data[offset]; offset += 1
        if offset + l > len(data): break
        v = data[offset:offset + l]; offset += l

        if t == _DTLV_VERSION and l >= 2:
            result.version = struct.unpack_from('<H', v)[0]
        elif t == _DTLV_XPAN_ID and l == 8:
            result.ext_pan_id = bytes(v)
        elif t == _DTLV_NWK_NAME and l > 0:
            result.network_name = v.rstrip(b'\x00').decode('utf-8', errors='replace')
        elif t == _DTLV_STEERING and l > 0:
            result.joinable = any(b != 0 for b in v)


def _parse_mle_tlvs(frame: bytes, offset: int, end: int,
                    result: ThreadNwkFrame) -> None:
    """Walk MLE TLVs in frame[offset:end] and populate result."""
    while offset + 2 <= end:
        tlv_type = frame[offset]; offset += 1
        tlv_len  = frame[offset]; offset += 1
        if offset + tlv_len > end: break
        value = frame[offset:offset + tlv_len]; offset += tlv_len

        if tlv_type == _TLV_SRC_ADDRESS and tlv_len >= 2:
            result.src_addr16 = struct.unpack_from('<H', value)[0]

        elif tlv_type == _TLV_ADDRESS16 and tlv_len >= 2:
            result.assigned_short = struct.unpack_from('<H', value)[0]

        elif tlv_type == _TLV_CHANNEL and tlv_len >= 3:
            # ChannelPage(1B) + Channel(2B LE)
            result.channel = struct.unpack_from('<H', value, 1)[0]

        elif tlv_type == _TLV_PAN_ID and tlv_len >= 2:
            result.pan_id = struct.unpack_from('<H', value)[0]

        elif tlv_type == _TLV_DISCOVERY and tlv_len > 0:
            _parse_discovery_tlv(value, result)


# ── Public API ────────────────────────────────────────────────────────────────

def parse(frame: bytes, payload_offset: int) -> ThreadNwkFrame | None:
    """
    Detect and parse Thread MLE from a 6LoWPAN-compressed MAC payload.

    Returns None if the payload is not recognisable as Thread MLE (wrong
    dispatch byte, wrong UDP port, frame too short).  Returns a
    ThreadNwkFrame for all confirmed MLE frames, including encrypted ones
    (encrypted=True, no TLV data), and plaintext Discovery frames (full
    network identity available).

    payload_offset must point to the first byte after the MAC header —
    i.e. mac.payload_offset for the received frame.  The final 2 bytes of
    frame are assumed to be the FCS appended by the NCP.
    """
    offset = payload_offset
    fcs_end = len(frame) - 2    # exclusive end, strips NCP-appended FCS

    # ── 1. IPHC header ────────────────────────────────────────────────────────
    iphc = _iphc_skip(frame, offset)
    if iphc is None:
        return None
    offset, nh_inline = iphc

    # ── 2. Locate UDP header ─────────────────────────────────────────────────
    if nh_inline is not None:
        # Uncompressed IPv6: next header byte was inline
        if nh_inline != 17:     # 17 = UDP
            return None
        if offset + 8 > fcs_end:
            return None
        src_port = struct.unpack_from('>H', frame, offset)[0]
        dst_port = struct.unpack_from('>H', frame, offset + 2)[0]
        offset  += 8            # skip src(2) + dst(2) + length(2) + checksum(2)
    else:
        # Compressed: expect NHC UDP next
        nhc = _nhc_udp_skip(frame, offset)
        if nhc is None:
            return None
        offset, src_port, dst_port = nhc

    if src_port != _MLE_PORT and dst_port != _MLE_PORT:
        return None

    # ── 3. MLE Security Suite ────────────────────────────────────────────────
    if offset >= fcs_end:
        return None
    suite = frame[offset]; offset += 1

    if suite == 0xFF:
        # Secured MLE — skip Auxiliary Security Header, command byte is encrypted
        if offset + 5 > fcs_end:
            return ThreadNwkFrame(encrypted=True)
        sec_ctrl    = frame[offset]; offset += 1
        key_id_mode = (sec_ctrl >> 3) & 0x03
        offset += 4             # frame counter
        offset += (0, 1, 5, 9)[key_id_mode]   # key ID field
        return ThreadNwkFrame(encrypted=True)

    if suite != 0x00:
        return None             # unknown security suite

    # ── 4. Plaintext MLE command and TLVs ────────────────────────────────────
    if offset >= fcs_end:
        return None
    cmd = frame[offset]; offset += 1

    result = ThreadNwkFrame(
        mle_cmd=cmd,
        mle_name=MLE_NAMES.get(cmd),
        encrypted=False,
    )

    _parse_mle_tlvs(frame, offset, fcs_end, result)
    return result
