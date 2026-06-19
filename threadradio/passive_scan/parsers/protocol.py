"""
protocol.py — Protocol classification for 802.15.4 frames.

Maps PAN IDs to Thread / Zigbee / unknown-802.15.4 by learning from beacon
payloads.  Once a PAN is classified, every subsequent frame on that PAN is
labelled accordingly without re-parsing the beacon.
"""

_THREAD_PROTOCOL_ID = 0x03
_ZIGBEE_PROTOCOL_ID = 0x00

PROTO_THREAD    = "thread"
PROTO_ZIGBEE    = "zigbee"
PROTO_IEEE80215 = "ieee802154"

_BROADCAST_PAN = 0xFFFF


def classify_beacon_payload(payload: bytes) -> str:
    """Identify Thread vs Zigbee from the first byte of a beacon payload."""
    if not payload:
        return PROTO_IEEE80215
    if payload[0] == _THREAD_PROTOCOL_ID:
        return PROTO_THREAD
    if payload[0] == _ZIGBEE_PROTOCOL_ID:
        return PROTO_ZIGBEE
    return PROTO_IEEE80215


class ProtocolRegistry:
    """
    Persistent PAN-ID → protocol mapping seeded from observed beacons.

    Once classified, a PAN stays classified for the lifetime of the scan.
    Multiple beacons on the same PAN reinforce rather than override the entry
    (first-wins, since a PAN shouldn't change protocol mid-scan).
    """

    def __init__(self) -> None:
        self._pan_proto: dict[int, str] = {}

    def learn_from_beacon(self, pan_id: int, payload: bytes) -> str:
        """Classify from a beacon payload; record and return the protocol."""
        proto = classify_beacon_payload(payload)
        if pan_id and pan_id != _BROADCAST_PAN:
            self._pan_proto.setdefault(pan_id, proto)
        return proto

    def classify(self, pan_id: int) -> str:
        """Return known protocol for pan_id, or PROTO_IEEE80215 if unknown."""
        return self._pan_proto.get(pan_id, PROTO_IEEE80215)

    def register(self, pan_id: int, proto: str) -> None:
        """Manually register a protocol for a PAN (e.g. from NWK-layer hints)."""
        if pan_id and pan_id != _BROADCAST_PAN:
            self._pan_proto[pan_id] = proto
