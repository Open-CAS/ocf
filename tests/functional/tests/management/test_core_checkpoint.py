#
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

"""
Core checkpoint: the data written to a core before the request is flushed to the
core volume, without blocking new dirty data. The tests run the steps of the
flush, events of the cache timer, one at a time on the test-controlled clock.
"""

import random

import pytest

from pyocf.time import advance_time_ms, reset_time
from pyocf.types.cache import Cache, CacheMode, CleaningPolicy
from pyocf.types.core import Core
from pyocf.types.data import Data
from pyocf.types.io import IoDir
from pyocf.types.shared import CacheLineSize, CheckpointOrder, OcfError, OcfErrorCode
from pyocf.types.volume import RamVolume, ErrorDevice, TraceDevice
from pyocf.types.volume_core import CoreVolume
from pyocf.utils import Size as S

pytestmark = pytest.mark.usefixtures("manual_timer")


def write_random(vol, queue, offset, size):
    content = random.randbytes(size)
    data = Data(size)
    data.write(content, size)
    vol.sync_io(queue, offset, data, IoDir.WRITE)
    return content


def dirty_lines(stats_owner):
    return int(stats_owner.get_stats()["usage"]["dirty"]["value"])


def start(cls=CacheLineSize.LINE_4KiB, cores=1, core_device=None):
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(200)),
        cache_mode=CacheMode.WB,
        cache_line_size=cls,
        metadata_volatile=True,
    )
    cache.set_cleaning_policy(CleaningPolicy.NOP)
    result = []
    for i in range(cores):
        device = core_device if core_device and i == 0 else RamVolume(S.from_MiB(100))
        core = Core.using_device(device, name=f"core{i}")
        cache.add_core(core)
        vol = CoreVolume(core)
        vol.open()
        result.append((core, device, vol))
    return cache, cache.get_default_queue(), result


def fill(vol, queue, line, start, size):
    written = {}
    addrs = list(range(start, start + size, line))
    random.shuffle(addrs)
    for addr in addrs:
        written[addr] = write_random(vol, queue, addr, line)
    return written


def run_until(cache, cond, limit=100000):
    """Run checkpoint steps until cond() holds, advancing the clock by the time
    to each next step. Returns the time advanced in ms."""
    elapsed = 0
    for _ in range(limit):
        if cond():
            return elapsed
        next_ms = cache.checkpoint_step()
        if next_ms != Cache.CHECKPOINT_IDLE:
            advance_time_ms(next_ms)
            elapsed += next_ms
    raise AssertionError("Condition not reached")


def on_core(device, written, line):
    data = device.get_bytes()
    return all(data[a : a + line] == content for a, content in written.items())


@pytest.mark.parametrize("cls", CacheLineSize)
def test_checkpoint_flushes_dirty_data(pyocf_ctx, cls):
    """With nothing written meanwhile, the checkpoint leaves the core clean and
    the data on the core volume."""
    cache, queue, [(core, device, vol)] = start(cls)
    line = int(cls)
    written = fill(vol, queue, line, 0, S.from_MiB(20).B)
    assert dirty_lines(core) > 0

    checkpoint = core.checkpoint()
    run_until(cache, checkpoint.done.is_set)

    assert checkpoint.error == 0
    assert dirty_lines(core) == 0
    assert on_core(device, written, line)


def test_checkpoint_nothing_dirty(pyocf_ctx):
    """With no dirty data, the checkpoint completes after the marking pass."""
    cache, queue, [(core, device, vol)] = start()

    checkpoint = core.checkpoint()
    cache.checkpoint_step()

    assert checkpoint.done.is_set()
    assert checkpoint.error == 0


def test_checkpoint_writes_after_marking(pyocf_ctx):
    """
    Lines written after the checkpoint was taken are written back and stay
    dirty; a marked line written again is flushed with its latest data.
    """
    cache, queue, [(core, device, vol)] = start()
    line = int(CacheLineSize.LINE_4KiB)
    written = fill(vol, queue, line, 0, S.from_MiB(20).B)

    checkpoint = core.checkpoint(100)
    cache.checkpoint_step()
    assert not checkpoint.done.is_set()

    # The flush starts from the lowest addresses: the highest are still marked
    for addr in sorted(written)[-64:]:
        written[addr] = write_random(vol, queue, addr, line)
    new = fill(vol, queue, line, S.from_MiB(40).B, S.from_MiB(1).B)

    run_until(cache, checkpoint.done.is_set)

    assert checkpoint.error == 0
    assert dirty_lines(core) == len(new)
    assert on_core(device, written, line)


def test_checkpoint_one_core(pyocf_ctx):
    """The checkpoint of a core flushes only that core."""
    cache, queue, cores = start(cores=2)
    line = int(CacheLineSize.LINE_4KiB)
    for core, device, vol in cores:
        fill(vol, queue, line, 0, S.from_MiB(10).B)
    dirty = dirty_lines(cores[1][0])

    checkpoint = cores[0][0].checkpoint()
    run_until(cache, checkpoint.done.is_set)

    assert checkpoint.error == 0
    assert dirty_lines(cores[0][0]) == 0
    assert dirty_lines(cores[1][0]) == dirty


def test_checkpoint_replaced(pyocf_ctx):
    """
    A request while a checkpoint is flushed takes a new checkpoint: both requests
    complete when it is flushed, data written in between included.
    """
    cache, queue, [(core, device, vol)] = start()
    line = int(CacheLineSize.LINE_4KiB)
    written = fill(vol, queue, line, 0, S.from_MiB(40).B)

    first = core.checkpoint(100)
    cache.checkpoint_step()
    assert not first.done.is_set()

    written.update(fill(vol, queue, line, S.from_MiB(50).B, S.from_MiB(5).B))
    second = core.checkpoint(100)
    cache.checkpoint_step()
    assert not first.done.is_set()

    run_until(cache, second.done.is_set)

    assert first.done.is_set()
    assert first.error == 0
    assert second.error == 0
    assert dirty_lines(core) == 0
    assert on_core(device, written, line)


@pytest.mark.parametrize("target", [50, 90])
def test_checkpoint_paced(pyocf_ctx, target):
    """A paced checkpoint completes at about the target share of its duration,
    following the schedule."""
    reset_time()
    cache, queue, [(core, device, vol)] = start()
    cache.set_checkpoint_target(target)
    line = int(CacheLineSize.LINE_4KiB)
    fill(vol, queue, line, 0, S.from_MiB(10).B)
    duration = 100
    plan = duration * 1000 * target / 100

    # Nothing is written meanwhile: the dirty lines are those left to flush
    marked = dirty_lines(core)
    checkpoint = core.checkpoint(duration)
    cache.checkpoint_step()

    elapsed = 0
    while not checkpoint.done.is_set():
        next_ms = cache.checkpoint_step()
        if next_ms != Cache.CHECKPOINT_IDLE:
            advance_time_ms(next_ms)
            elapsed += next_ms
        left = dirty_lines(core)
        due = min(1.0, elapsed / plan)
        # Not ahead of the schedule by more than a few portions
        assert (marked - left) / marked <= due + 0.05
        assert elapsed <= duration * 1000

    assert checkpoint.error == 0
    assert elapsed >= plan * 8 / 9
    assert dirty_lines(core) == 0


@pytest.mark.parametrize("second_duration", [0, 40])
def test_checkpoint_paced_per_core(pyocf_ctx, second_duration):
    """The checkpoints of two cores, taken at different times, are each paced
    to their own duration: a later, shorter or unpaced one does not pull in
    the other."""
    reset_time()
    target = 90
    cache, queue, cores = start(cores=2)
    cache.set_checkpoint_target(target)
    line = int(CacheLineSize.LINE_4KiB)
    for core, device, vol in cores:
        fill(vol, queue, line, 0, S.from_MiB(10).B)
    first_duration = 100
    second_start = 30

    first = cores[0][0].checkpoint(first_duration)
    second = None
    done = {}
    elapsed = 0
    while len(done) < 2:
        if second is None and elapsed >= second_start * 1000:
            second = cores[1][0].checkpoint(second_duration)
        next_ms = cache.checkpoint_step()
        for name, checkpoint in (("first", first), ("second", second)):
            if checkpoint and checkpoint.done.is_set() and name not in done:
                done[name] = elapsed
        if next_ms == Cache.CHECKPOINT_IDLE:
            next_ms = 1000
        if second is None:
            next_ms = min(next_ms, second_start * 1000 - elapsed)
        advance_time_ms(next_ms)
        elapsed += next_ms
        assert elapsed <= first_duration * 1000

    assert first.error == 0
    assert second.error == 0
    assert dirty_lines(cores[0][0]) == 0
    assert dirty_lines(cores[1][0]) == 0

    first_plan = first_duration * 1000 * target / 100
    assert first_plan * 8 / 9 <= done["first"] <= first_duration * 1000

    second_end = (second_start + second_duration) * 1000
    if second_duration:
        second_plan = second_duration * 1000 * target / 100
        assert second_start * 1000 + second_plan * 8 / 9 <= done["second"]
        assert done["second"] <= second_end
    else:
        assert done["second"] < done["first"]


def test_checkpoint_duration_max(pyocf_ctx):
    """A checkpoint takes a duration up to a day."""
    cache, queue, [(core, device, vol)] = start()

    checkpoint = core.checkpoint(24 * 60 * 60)
    run_until(cache, checkpoint.done.is_set)
    assert checkpoint.error == 0

    with pytest.raises(OcfError):
        core.checkpoint(24 * 60 * 60 + 1)


def test_checkpoint_target_range(pyocf_ctx):
    """The checkpoint target defaults to 90 % and is set within <1-100>."""
    cache, queue, cores = start()
    assert cache.get_checkpoint_target() == 90

    for target in [0, 101]:
        with pytest.raises(OcfError):
            cache.set_checkpoint_target(target)
        assert cache.get_checkpoint_target() == 90

    for target in [1, 100]:
        cache.set_checkpoint_target(target)
        assert cache.get_checkpoint_target() == target


def test_checkpoint_target_persistent(pyocf_ctx):
    """The checkpoint target is restored from the cache metadata on load."""
    cache_device = RamVolume(S.from_MiB(200))
    cache = Cache.start_on_device(cache_device, cache_mode=CacheMode.WB)
    cache.set_checkpoint_target(42)
    cache.stop()

    cache = Cache.load_from_device(cache_device, open_cores=False)
    assert cache.get_checkpoint_target() == 42


def test_checkpoint_order_range(pyocf_ctx):
    """The checkpoint order defaults to sequential and is set to a known one."""
    cache, queue, cores = start()
    assert cache.get_checkpoint_order() == CheckpointOrder.SEQUENTIAL

    with pytest.raises(OcfError):
        cache.set_checkpoint_order(len(CheckpointOrder))
    assert cache.get_checkpoint_order() == CheckpointOrder.SEQUENTIAL

    for order in CheckpointOrder:
        cache.set_checkpoint_order(order)
        assert cache.get_checkpoint_order() == order


def test_checkpoint_order_persistent(pyocf_ctx):
    """The checkpoint order is restored from the cache metadata on load."""
    cache_device = RamVolume(S.from_MiB(200))
    cache = Cache.start_on_device(cache_device, cache_mode=CacheMode.WB)
    cache.set_checkpoint_order(CheckpointOrder.SPREAD)
    cache.stop()

    cache = Cache.load_from_device(cache_device, open_cores=False)
    assert cache.get_checkpoint_order() == CheckpointOrder.SPREAD


@pytest.mark.parametrize("order", [CheckpointOrder.SEQUENTIAL, CheckpointOrder.SPREAD])
def test_checkpoint_order(pyocf_ctx, order):
    """The sequential flush writes the core in the order of its addresses, the
    spread one in separate spans of 64 KiB."""
    reset_time()
    pyocf_ctx.register_volume_type(TraceDevice)
    writes = []

    def trace(vol, io_type, rw, addr, nbytes, flags):
        if io_type == TraceDevice.IoType.Data and rw == IoDir.WRITE:
            writes.append((addr, nbytes))
        return True

    cache, queue, [(core, device, vol)] = start(
        core_device=TraceDevice(RamVolume(S.from_MiB(100)), trace_fcn=trace)
    )
    cache.set_checkpoint_order(order)
    line = int(CacheLineSize.LINE_4KiB)
    written = fill(vol, queue, line, 0, S.from_MiB(20).B)

    checkpoint = core.checkpoint(100)
    run_until(cache, checkpoint.done.is_set)

    assert checkpoint.error == 0
    assert dirty_lines(core) == 0
    assert on_core(device.vol, written, line)

    spans = []
    for addr, nbytes in writes:
        if spans and spans[-1][1] == addr:
            spans[-1][1] += nbytes
        else:
            spans.append([addr, addr + nbytes])

    if order == CheckpointOrder.SEQUENTIAL:
        assert spans == [[0, S.from_MiB(20).B]]
    else:
        assert all(end - start == S.from_KiB(64).B for start, end in spans)


def test_checkpoint_order_changed(pyocf_ctx):
    """A checkpoint goes on in the new order when it is changed meanwhile, and
    completes once all of its data is flushed."""
    reset_time()
    cache, queue, [(core, device, vol)] = start()
    line = int(CacheLineSize.LINE_4KiB)
    written = fill(vol, queue, line, 0, S.from_MiB(20).B)
    marked = dirty_lines(core)

    checkpoint = core.checkpoint(100)
    run_until(cache, lambda: dirty_lines(core) < marked / 2)
    cache.set_checkpoint_order(CheckpointOrder.SPREAD)
    run_until(cache, checkpoint.done.is_set)

    assert checkpoint.error == 0
    assert dirty_lines(core) == 0
    assert on_core(device, written, line)


def test_checkpoint_cache_stopped_dirty(pyocf_ctx):
    """The core leaving the cache with dirty data fails the request."""
    cache, queue, [(core, device, vol)] = start()
    line = int(CacheLineSize.LINE_4KiB)
    fill(vol, queue, line, 0, S.from_MiB(20).B)

    checkpoint = core.checkpoint(100)
    cache.checkpoint_step()
    assert not checkpoint.done.is_set()
    cache.stop()

    assert checkpoint.done.is_set()
    assert checkpoint.error == -OcfErrorCode.OCF_ERR_CORE_NOT_AVAIL


def test_checkpoint_cache_stopped_flushed(pyocf_ctx):
    """The core leaving the cache with no dirty data completes the request."""
    cache, queue, [(core, device, vol)] = start()
    line = int(CacheLineSize.LINE_4KiB)
    written = fill(vol, queue, line, 0, S.from_MiB(20).B)

    checkpoint = core.checkpoint(100)
    cache.checkpoint_step()
    assert not checkpoint.done.is_set()
    cache.flush()
    cache.stop()

    assert checkpoint.done.is_set()
    assert checkpoint.error == 0
    assert on_core(device, written, line)


def test_checkpoint_core_write_error(pyocf_ctx):
    """A failed write to the core fails the request."""
    core_device = ErrorDevice(RamVolume(S.from_MiB(100)), armed=False)
    cache, queue, [(core, device, vol)] = start(core_device=core_device)
    line = int(CacheLineSize.LINE_4KiB)
    fill(vol, queue, line, 0, S.from_MiB(10).B)

    core_device.error_seq_no = {IoDir.WRITE: 0, IoDir.READ: -1}
    core_device.armed = True

    checkpoint = core.checkpoint()
    run_until(cache, checkpoint.done.is_set)

    assert checkpoint.error != 0


def test_checkpoint_core_write_error_flushes_the_rest(pyocf_ctx):
    """A failed write to the core fails the checkpoint, but doesn't stop it: the
    rest of the dirty data gets to the core and only the cleaning requests with
    a failed write, up to 1024 lines each, stay dirty."""
    core_device = ErrorDevice(RamVolume(S.from_MiB(100)), data_only=True, armed=False)
    cache, queue, [(core, device, vol)] = start(core_device=core_device)
    line = int(CacheLineSize.LINE_4KiB)
    # Every other line, so that each is written to the core on its own
    written = {}
    for addr in range(0, S.from_MiB(40).B, 2 * line):
        written[addr] = write_random(vol, queue, addr, line)
    bad = {0, 2 * line * 100, 2 * line * 3000}
    core_device.set_mapping(bad)
    core_device.arm()

    checkpoint = core.checkpoint()
    run_until(cache, checkpoint.done.is_set)

    assert checkpoint.error != 0
    assert len(bad) <= dirty_lines(core) <= len(bad) * 1024

    core_device.disarm()
    cache.flush()
    assert on_core(core_device.vol, written, line)
