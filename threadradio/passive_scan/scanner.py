"""
scanner.py — Passive IEEE 802.15.4 capture with channel hopping.

Puts the NCP into MONITOR filter mode (all frames regardless of FCS or
address match) and cycles through channels, yielding a CapturedFrame for
every received packet.

In active mode (active=True) a beacon request is injected at the start of
each channel dwell.  The dwell window itself catches any beacon responses
that arrive — whether triggered by this probe or by other devices on air.
Channel switching is explicit via PROP_PHY_CHAN, unlike the active scanner
which embeds the channel in TX frame metadata.
"""

import struct
import sys
import time
from collections.abc import Generator

from ..hardware import spinel
from .observer import CapturedFrame


_ACTIVE_REPEAT_MS = 150   # re-probe interval within each channel dwell


def _beacon_request_tx(channel: int, seq: int) -> bytes:
    req = bytearray(spinel.BEACON_REQUEST)
    req[2] = seq & 0xFF
    return (
        struct.pack('<H', len(req)) + bytes(req)
        + bytes([channel, 4, 15, 1, 0, 0, 0])
        + struct.pack('<II', 0, 0)
        + bytes([channel])
        + struct.pack('<b', 0)
    )


def passive_scan(
    radio,
    channels: list[int] | range = range(11, 27),
    dwell_ms: int = 500,
    deadline: float | None = None,
    single_pass: bool = False,
    active: bool = False,
) -> Generator[CapturedFrame, None, None]:
    """
    Generator: passive 802.15.4 capture across one or more channels.

    Yields CapturedFrame for every received packet.  The generator loops
    continuously through the channel list until deadline is reached, Ctrl+C
    is raised, or single_pass=True causes it to exit after one full sweep.

    The NCP is restored to NORMAL filter mode and PHY disabled on exit,
    including when the consumer breaks early or raises.

    Args:
        channels:    802.15.4 channels to cycle through (default 11-26).
        dwell_ms:    Listening time per channel per pass, in milliseconds.
                     Longer dwell catches more sporadic traffic; 500-2000ms is
                     typical.  Active scanners use 300ms; passive needs more
                     since we are not soliciting responses.
        deadline:    Absolute time.monotonic() at which to stop; None = unlimited.
        single_pass: Exit after one sweep of all channels instead of looping.
        active:      If True, inject a broadcast beacon request at the start of
                     each channel dwell to solicit beacon responses.  MONITOR
                     mode remains active, so all traffic (not just responses to
                     our probes) is still captured during the dwell window.
    """
    channels = list(channels)

    radio.prop_set(spinel.PROP_PHY_ENABLED, 1)
    radio.prop_set(spinel.PROP_MAC_FILTER_MODE, spinel.MAC_FILTER_MODE_MONITOR)
    radio.prop_set(spinel.PROP_MAC_RAW_STREAM_ENABLED, 1)

    seq = 0

    try:
        while True:
            for channel in channels:
                if deadline is not None and time.monotonic() >= deadline:
                    return
                radio.prop_set(spinel.PROP_PHY_CHAN, channel)

                if active:
                    radio._prop_set_raw(spinel.PROP_STREAM_RAW,
                                        _beacon_request_tx(channel, seq))
                    seq = (seq + 1) & 0xFF

                ch_deadline = time.monotonic() + dwell_ms / 1000
                next_tx     = time.monotonic() + _ACTIVE_REPEAT_MS / 1000

                while time.monotonic() < ch_deadline:
                    now = time.monotonic()
                    ms  = max(1, int((ch_deadline - now) * 1000))
                    if active and next_tx < ch_deadline:
                        ms = min(ms, max(1, int((next_tx - now) * 1000)))

                    pkt = radio.recv(timeout_ms=ms)

                    if active and time.monotonic() >= next_tx:
                        radio._prop_set_raw(spinel.PROP_STREAM_RAW,
                                            _beacon_request_tx(channel, seq))
                        seq    = (seq + 1) & 0xFF
                        next_tx += _ACTIVE_REPEAT_MS / 1000

                    if pkt is None:
                        continue
                    _, _, prop_id, value = pkt
                    if prop_id != spinel.PROP_STREAM_RAW:
                        continue

                    frame, meta = spinel.parse_stream_raw(value)
                    if meta:
                        rssi, noise, _, (ch, lqi, ts_us), (recv_err,) = meta
                    else:
                        rssi = lqi = noise = recv_err = 0
                        ch = channel; ts_us = 0

                    if radio.debug:
                        fc = int.from_bytes(frame[:2], 'little') if len(frame) >= 2 else 0
                        print(
                            f"[passive ch={ch}] {len(frame)}B  FC=0x{fc:04x}"
                            f"  rssi={rssi}  lqi={lqi}"
                            + (f"  err={recv_err}" if recv_err else "")
                            + f":  {frame.hex()}",
                            file=sys.stderr,
                        )

                    yield CapturedFrame(
                        raw=frame, channel=ch, rssi=rssi, lqi=lqi,
                        timestamp_us=ts_us, noise=noise, recv_err=recv_err,
                    )

            if single_pass or (deadline is not None and time.monotonic() >= deadline):
                return
    finally:
        radio.prop_set(spinel.PROP_MAC_FILTER_MODE, spinel.MAC_FILTER_MODE_NORMAL)
        radio.prop_set(spinel.PROP_MAC_RAW_STREAM_ENABLED, 0)
        radio.prop_set(spinel.PROP_PHY_ENABLED, 0)
