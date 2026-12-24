"""P4.5 F-01: a real Ctrl+C during banner pacing is noticed promptly on Windows.

On Windows a Ctrl+C is not delivered while a thread is blocked in a timed
``Condition.wait``. With several workers the calling thread paces banner
connections with ``_ConditionPacer``, so before F-01 a Ctrl+C waited out the
whole rate interval (10 s at ``--rate 0.1``). The pacer now waits in short
slices.

This is the one test that sends a real SIGINT to the test process and
measures real time, so it is Windows-only (POSIX delivers the signal at once
either way). Sockets are in-memory fakes and DNS is never used. The signal
is sent only once the scan is known to be waiting for the banner's turn, 10 s
before that wait could end, so it always lands inside ``run_scan``.
"""

import signal
import sys
import threading
import time
from typing import Any, Self

import pytest

from netsentinel._ratelimit import WAIT_SLICE_SECONDS, _ConditionPacer
from netsentinel.config import ScanConfig
from netsentinel.models import BannerStatus, ScanStatus
from netsentinel.service import ScanDeps, ScanInterrupted, ScanRequest, run_scan

# Generous bound for "promptly": far below the 10 s interval, far above one slice.
PROMPT_SECONDS = 2.0
REAL_LIMIT = 10.0


class _OpenSocket:
    """Every connection succeeds; a banner read would return one line."""

    created = threading.Event()

    def __init__(self, family: int, type_: int) -> None:
        del family, type_
        _OpenSocket.created.set()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def settimeout(self, timeout: float) -> None:
        del timeout

    def connect(self, address: Any) -> None:
        del address

    def recv(self, size: int) -> bytes:
        del size
        return b"hello\n"


@pytest.mark.windows
@pytest.mark.skipif(sys.platform != "win32", reason="the delayed Ctrl+C is Windows-only")
def test_ctrl_c_during_banner_pacing_with_workers_is_prompt() -> None:
    assert WAIT_SLICE_SECONDS * 10 < PROMPT_SECONDS
    _OpenSocket.created.clear()
    request = ScanRequest(
        ("127.0.0.1",), (80,), ScanConfig(rate=0.1, workers=2, banner=True, timeout=1.0)
    )
    deps = ScanDeps(socket_factory=_OpenSocket, pacer=_ConditionPacer(), notice=lambda _: None)
    sent: list[float] = []

    def press_ctrl_c() -> None:
        # The probe's socket is the scan's first; the banner's must then wait
        # 10 s for the rate limit, in the calling thread.
        if _OpenSocket.created.wait(REAL_LIMIT):
            time.sleep(0.3)
            sent.append(time.perf_counter())
            signal.raise_signal(signal.SIGINT)

    helper = threading.Thread(target=press_ctrl_c, daemon=True)
    try:
        helper.start()
        with pytest.raises(ScanInterrupted) as caught:
            run_scan(request, deps)
        noticed = time.perf_counter()
        helper.join(REAL_LIMIT)
    except KeyboardInterrupt:  # pragma: no cover - only if the signal missed run_scan
        pytest.fail("the Ctrl+C arrived outside run_scan")
    assert sent, "Ctrl+C was never sent"
    assert noticed - sent[0] < PROMPT_SECONDS
    summary = caught.value.summary
    assert summary.interrupted
    assert summary.banner_interrupted  # it arrived during banner collection
    (result,) = summary.results
    assert result.status is ScanStatus.OPEN
    assert result.banner is not None
    assert result.banner.status is BannerStatus.INTERRUPTED
