"""
scanner.py — Passive IEEE 802.15.4 capture with channel hopping.

Puts the NCP into MONITOR filter mode (all frames regardless of FCS or
address match) and cycles through channels, yielding a CapturedFrame for
every received packet.  No frames are transmitted.

Channel switching is explicit via PROP_PHY_CHAN, unlike the active scanner
which embeds the channel in TX frame metadata.
"""

import sys
import time
from collections.abc import Generator

from ..hardware import spinel
from .observer import CapturedFrame


def passive_scan(
    radio,
    channels: list[int] | range = range(11, 27),
    dwell_ms: int = 500,
    deadline: float | None = None,
    single_pass: bool = False,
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
    """
    channels = list(channels)

    radio.prop_set(spinel.PROP_PHY_ENABLED, 1)
    radio.prop_set(spinel.PROP_MAC_FILTER_MODE, spinel.MAC_FILTER_MODE_MONITOR)
    radio.prop_set(spinel.PROP_MAC_RAW_STREAM_ENABLED, 1)

    try:
        while True:
            for channel in channels:
                if deadline is not None and time.monotonic() >= deadline:
                    return
                radio.prop_set(spinel.PROP_PHY_CHAN, channel)

                ch_deadline = time.monotonic() + dwell_ms / 1000
                while time.monotonic() < ch_deadline:
                    ms  = max(1, int((ch_deadline - time.monotonic()) * 1000))
                    pkt = radio.recv(timeout_ms=ms)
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
