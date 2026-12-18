#
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

import pytest

from pyocf.types.timer import Timer
from pyocf.ocf import OcfLib

# Interval reported by a cleaning policy with no work until kicked
CLEANER_DISABLE = 0xFFFFFFFF


class ManualCleaner:
    """Controls cleaner iterations one at a time from the test.

    The timers of the caches do not fire by themselves (manual timer mode),
    so the cleaner only runs when run() is called. Each run() kicks the
    cleaner, runs the timer events due - a single cleaner iteration - and
    waits for it to complete.
    """

    def __init__(self):
        self.last_interval = None

    def run(self, cache):
        """Run one cleaner iteration and wait for it to complete."""
        OcfLib.getInstance().ocf_kick_cleaner(cache.cache_handle)
        next_ms = Timer.run(cache)
        self.last_interval = CLEANER_DISABLE if next_ms is None else next_ms

    def run_until_idle(self, cache):
        """Run iterations until the cleaner reports it has nothing to do.

        The cleaner asks to be run again at once (interval 0) while it
        still has work to do and reports a non-zero interval (the configured
        wake_up_time, in ms) once it is finished. This loop keeps running
        the cleaner until that non-zero interval is reported.
        """
        for _ in range(10000):
            self.run(cache)
            if self.last_interval > 0:
                return
        raise AssertionError("Cleaner did not become idle after 10000 iterations")


@pytest.fixture
def manual_cleaner(manual_timer):
    yield ManualCleaner()
