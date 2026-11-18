#
# Copyright(c) 2019-2021 Intel Corporation
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

from ctypes import c_void_p, c_uint32, c_int, CFUNCTYPE, Structure
from threading import Thread, Condition
from time import monotonic

from ..ocf import OcfLib


class TimerOps(Structure):
    INIT = CFUNCTYPE(c_int, c_void_p)
    SET = CFUNCTYPE(None, c_void_p, c_uint32)
    STOP = CFUNCTYPE(None, c_void_p)

    _fields_ = [("init", INIT), ("set", SET), ("stop", STOP)]


class _TimerState:
    def __init__(self):
        self.cond = Condition()
        self.stopped = False
        self.deadline = None
        self.last_ms = None
        self.thread = None


class Timer:
    """One-shot timer of a cache: a thread that calls ocf_timer_run() when
    the time requested by OCF elapses.

    In manual mode the timer never fires by itself: the test runs the events
    due with run(), on the clock it controls (see pyocf.time).
    """

    _timers = {}
    manual = False

    @classmethod
    def get_ops(cls):
        return TimerOps(init=cls._init, set=cls._set, stop=cls._stop)

    @classmethod
    def set_manual(cls, manual):
        cls.manual = manual
        for state in cls._timers.values():
            with state.cond:
                state.cond.notify()

    @staticmethod
    def _find(cache):
        for timer, state in Timer._timers.items():
            if lib.ocf_timer_get_cache(timer) == cache.cache_handle.value:
                return timer, state
        raise AssertionError("No timer registered for cache")

    @staticmethod
    def _timer_thread(timer, state):
        while True:
            with state.cond:
                while not state.stopped:
                    if state.deadline is not None and not Timer.manual:
                        timeout = state.deadline - monotonic()
                        if timeout <= 0:
                            break
                    else:
                        timeout = None
                    state.cond.wait(timeout)
                if state.stopped:
                    return
                state.deadline = None

            lib.ocf_timer_run(timer)

    @staticmethod
    @TimerOps.INIT
    def _init(timer):
        state = _TimerState()
        Timer._timers[timer] = state

        state.thread = Thread(
            target=Timer._timer_thread, args=(timer, state), daemon=True, name="timer",
        )
        state.thread.start()
        return 0

    @staticmethod
    @TimerOps.SET
    def _set(timer, ms):
        state = Timer._timers.get(timer)
        if state is None:
            return
        with state.cond:
            state.deadline = monotonic() + ms / 1000.0
            state.last_ms = ms
            state.cond.notify()

    @staticmethod
    @TimerOps.STOP
    def _stop(timer):
        state = Timer._timers.pop(timer, None)
        if state is None:
            return
        with state.cond:
            state.stopped = True
            state.cond.notify()
        state.thread.join()

    @staticmethod
    def run(cache):
        """Run the timer events of the cache that are due and wait for them
        to complete. Returns the time in ms to the next firing of the timer
        requested meanwhile, None if none was."""
        timer, state = Timer._find(cache)
        with state.cond:
            state.last_ms = None
            state.deadline = None
        lib.ocf_timer_run(timer)
        cache.settle()
        with state.cond:
            return state.last_ms

    @staticmethod
    def armed_ms(cache):
        """Time in ms to the firing of the timer requested last, None if the
        timer is idle."""
        timer, state = Timer._find(cache)
        with state.cond:
            return state.last_ms if state.deadline is not None else None


lib = OcfLib.getInstance()
lib.ocf_timer_get_cache.argtypes = [c_void_p]
lib.ocf_timer_get_cache.restype = c_void_p
lib.ocf_timer_run.argtypes = [c_void_p]
lib.ocf_timer_run.restype = None
lib.ocf_kick_cleaner.argtypes = [c_void_p]
lib.ocf_kick_cleaner.restype = None
