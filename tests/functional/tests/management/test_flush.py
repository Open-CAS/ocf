#
# Copyright(c) 2024 Huawei Technologies Co., Ltd.
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

from ctypes import c_int, c_void_p
import os
import random

import pytest

from pyocf.utils import Size as S
from pyocf.types.cache import Cache, CacheMode, CleaningPolicy
from pyocf.types.core import Core
from pyocf.types.volume import ErrorDevice, RamVolume, TraceDevice, Volume
from pyocf.types.volume_core import CoreVolume
from pyocf.types.data import Data
from pyocf.types.io import IoDir, Sync
from pyocf.types.shared import CacheLineSize, OcfCompletion, OcfError, OcfErrorCode
from pyocf.rio import Rio, ReadWrite


def test_flush_cache(pyocf_ctx):
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(50)), cache_mode=CacheMode.WB, metadata_volatile=True
    )
    core = Core.using_device(RamVolume(S.from_MiB(100)))

    cache.add_core(core)

    cache.set_cleaning_policy(CleaningPolicy.NOP)

    cfv = CoreVolume(core)
    queue = core.cache.get_default_queue()
    r = Rio().target(cfv).bs(S.from_KiB(4))

    r.copy().readwrite(ReadWrite.WRITE).size(S.from_MiB(10)).run([queue])

    stats = cache.get_stats()
    assert S(stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(10)

    cache.flush()

    stats = cache.get_stats()
    assert S(stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(0)


def test_flush_core(pyocf_ctx):
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(50)), cache_mode=CacheMode.WB, metadata_volatile=True
    )
    core1 = Core.using_device(RamVolume(S.from_MiB(100)), name="core1")
    core2 = Core.using_device(RamVolume(S.from_MiB(100)), name="core2")

    cache.add_core(core1)
    cache.add_core(core2)

    cache.set_cleaning_policy(CleaningPolicy.NOP)

    cfv1 = CoreVolume(core1)
    cfv2 = CoreVolume(core2)
    queue = cache.get_default_queue()

    r1 = Rio().target(cfv1).bs(S.from_KiB(4))
    r2 = Rio().target(cfv2).bs(S.from_KiB(4))

    r1.copy().readwrite(ReadWrite.WRITE).size(S.from_MiB(10)).run([queue])
    r2.copy().readwrite(ReadWrite.WRITE).size(S.from_MiB(10)).run([queue])

    cache_stats = cache.get_stats()
    assert S(cache_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(20)

    core1_stats = core1.get_stats()
    assert S(core1_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(10)

    core2_stats = core2.get_stats()
    assert S(core2_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(10)

    core1.flush()

    cache_stats = cache.get_stats()
    assert S(cache_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(10)

    core1_stats = core1.get_stats()
    assert S(core1_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(0)

    core2_stats = core2.get_stats()
    assert S(core2_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(10)

    core2.flush()

    cache_stats = cache.get_stats()
    assert S(cache_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(0)

    core1_stats = core1.get_stats()
    assert S(core1_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(0)

    core2_stats = core2.get_stats()
    assert S(core2_stats["usage"]["dirty"]["value"] * 4096) == S.from_MiB(0)


def write_random(vol, queue, offset, size):
    content = random.randbytes(size)
    data = Data(size)
    data.write(content, size)
    vol.sync_io(queue, offset, data, IoDir.WRITE)
    return content


def dirty_bytes(stats):
    return S(stats["usage"]["dirty"]["value"] * 4096)


@pytest.mark.parametrize("cls", CacheLineSize)
def test_flush_more_than_one_portion(pyocf_ctx, cls):
    """
    A flush cleans the dirty data in portions of at most 100 MiB, collected while
    sweeping the cache lines. With more dirty data than that, every portion has to be
    flushed for the core to end up with the data held in the cache.
    """
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(400)),
        cache_mode=CacheMode.WB,
        cache_line_size=cls,
        metadata_volatile=True,
    )
    core_device = RamVolume(S.from_MiB(300))
    core = Core.using_device(core_device)
    cache.add_core(core)
    cache.set_cleaning_policy(CleaningPolicy.NOP)
    vol = CoreVolume(core)
    vol.open()
    queue = cache.get_default_queue()

    for mib in range(250):
        write_random(vol, queue, mib * S.from_MiB(1).B, S.from_MiB(1).B)
    assert dirty_bytes(cache.get_stats()) == S.from_MiB(250)

    cache.flush()

    assert dirty_bytes(cache.get_stats()) == S.from_MiB(0)
    assert cache.get_stats()["usage"]["occupancy"]["value"] > 0, "flush does not invalidate"
    # md5() of the exported object closes it - last
    assert core_device.md5() == vol.md5()


def test_flush_core_write_error(pyocf_ctx):
    """
    A failed write to the core fails the flush, but doesn't stop it: the rest
    of the dirty data, also behind the failed lines, gets to the core and only
    the cleaning requests with a failed write, up to 1024 lines each, stay dirty.
    """
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(100)), cache_mode=CacheMode.WB, metadata_volatile=True
    )
    core_device = ErrorDevice(RamVolume(S.from_MiB(100)), data_only=True, armed=False)
    core = Core.using_device(core_device)
    cache.add_core(core)
    cache.set_cleaning_policy(CleaningPolicy.NOP)
    vol = CoreVolume(core)
    vol.open()
    queue = cache.get_default_queue()
    line = int(CacheLineSize.LINE_4KiB)

    # Every other line, so that each is written to the core on its own
    written = {}
    for addr in range(0, S.from_MiB(40).B, 2 * line):
        written[addr] = write_random(vol, queue, addr, line)
    bad = {0, 2 * line * 100, 2 * line * 3000}
    core_device.set_mapping(bad)
    core_device.arm()

    with pytest.raises(OcfError):
        cache.flush()

    dirty = dirty_bytes(cache.get_stats())
    assert S(len(bad) * line) <= dirty <= S(len(bad) * 1024 * line)

    core_device.disarm()
    cache.flush()
    data = core_device.vol.get_bytes()
    for addr, content in written.items():
        assert data[addr : addr + line] == content


def test_flush_interleaved_cores(pyocf_ctx):
    """
    With the dirty lines of several cores interleaved in the cache, a core flush cleans
    only the lines of its core, and a cache flush - swept in slices concurrently, one
    per core with dirty data - cleans all of them.
    """
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(300)), cache_mode=CacheMode.WB, metadata_volatile=True
    )
    core_devices = [RamVolume(S.from_MiB(100)) for _ in range(4)]
    cores = [Core.using_device(dev, name=f"core{i}") for i, dev in enumerate(core_devices)]
    for core in cores:
        cache.add_core(core)
    cache.set_cleaning_policy(CleaningPolicy.NOP)
    vols = [CoreVolume(core) for core in cores]
    for vol in vols:
        vol.open()
    queue = cache.get_default_queue()

    for mib in range(40):
        for vol in vols:
            write_random(vol, queue, mib * S.from_MiB(1).B, S.from_MiB(1).B)
    assert dirty_bytes(cache.get_stats()) == S.from_MiB(160)

    cores[2].flush()

    for i, core in enumerate(cores):
        expected = S.from_MiB(0) if i == 2 else S.from_MiB(40)
        assert dirty_bytes(core.get_stats()) == expected
    assert dirty_bytes(cache.get_stats()) == S.from_MiB(120)

    cache.flush()

    assert dirty_bytes(cache.get_stats()) == S.from_MiB(0)
    for core in cores:
        assert dirty_bytes(core.get_stats()) == S.from_MiB(0)
    # md5() of the exported object closes it - last
    for dev, vol in zip(core_devices, vols):
        assert dev.md5() == vol.md5()


@pytest.mark.parametrize("cls", CacheLineSize)
def test_flush_contiguous_dirty_data_in_runs(pyocf_ctx, cls):
    """
    Contiguous dirty data is written to the core in large writes of consecutive lines, even
    if its cache lines are in a different order: the flush sweeps the hash table, where
    consecutive core lines are in consecutive buckets, and the cleaner merges the adjacent
    lines of a request into one write. Sparse dirty data elsewhere is flushed too.
    """
    pyocf_ctx.register_volume_type(TraceDevice)
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(200)),
        cache_mode=CacheMode.WB,
        cache_line_size=cls,
        metadata_volatile=True,
    )
    flushing = False
    writes = []

    def trace(vol, io_type, rw, addr, nbytes, flags):
        if flushing and io_type == TraceDevice.IoType.Data and rw == IoDir.WRITE:
            writes.append((addr, nbytes))
        return True

    core_device = TraceDevice(RamVolume(S.from_MiB(300)), trace_fcn=trace)
    core = Core.using_device(core_device)
    cache.add_core(core)
    cache.set_cleaning_policy(CleaningPolicy.NOP)
    vol = CoreVolume(core)
    vol.open()
    queue = cache.get_default_queue()
    line = int(cls)

    # 60 MiB written line by line in random order, so that the cache lines are allocated in
    # an order unrelated to the core addresses
    written = {}
    dense = list(range(0, S.from_MiB(60).B, line))
    random.shuffle(dense)
    for addr in dense:
        written[addr] = write_random(vol, queue, addr, line)
    # a few lines elsewhere
    sparse = random.sample(range(S.from_MiB(200).B, S.from_MiB(300).B, line), 16)
    for addr in sparse:
        written[addr] = write_random(vol, queue, addr, line)

    flushing = True
    cache.flush()
    flushing = False

    assert dirty_bytes(cache.get_stats()) == S.from_MiB(0)
    lines_written = [addr + i for addr, nbytes in writes for i in range(0, nbytes, line)]
    dense_lines = [addr for addr in lines_written if addr < S.from_MiB(100).B]
    assert sorted(dense_lines) == list(range(0, S.from_MiB(60).B, line)), "every dense line written once"
    dense_writes = [addr for addr, _ in writes if addr < S.from_MiB(100).B]
    assert len(dense_writes) <= 0.1 * len(dense_lines), "contiguous data written in large writes"
    assert sorted(addr for addr in lines_written if addr >= S.from_MiB(200).B) == sorted(sparse)
    core_bytes = core_device.vol.get_bytes()
    assert all(core_bytes[addr : addr + line] == content for addr, content in written.items())


def test_flush_merges_contiguous_lines(pyocf_ctx):
    """
    Flush writes contiguous dirty ranges of adjacent cache lines to the core
    in one I/O, and dirty ranges with a gap between them in separate I/Os
    """
    core_writes = []
    tracing = False

    def trace_core_writes(vol, io_type, rw, addr, nbytes, flags):
        if tracing and io_type == TraceDevice.IoType.Data and rw == IoDir.WRITE:
            core_writes.append((addr, nbytes))
        return True

    pyocf_ctx.register_volume_type(TraceDevice)

    core_ram = RamVolume(S.from_MiB(100))
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(50)),
        cache_mode=CacheMode.WB,
        cache_line_size=CacheLineSize.LINE_8KiB,
        metadata_volatile=True,
    )
    core = Core.using_device(TraceDevice(core_ram, trace_fcn=trace_core_writes))
    cache.add_core(core)
    cache.set_cleaning_policy(CleaningPolicy.NOP)

    vol = CoreVolume(core)
    queue = cache.get_default_queue()

    ranges = [
        # 32 adjacent full lines
        (0, int(S.from_KiB(256))),
        # The second half of a line and the next full line
        (int(S.from_MiB(2) + S.from_KiB(4)), int(S.from_KiB(12))),
        # A full line and the first half of the next one
        (int(S.from_MiB(3)), int(S.from_KiB(12))),
    ]
    # Every other line
    ranges += [(int(S.from_MiB(1) + i * S.from_KiB(16)), int(S.from_KiB(8))) for i in range(8)]
    contents = {}

    vol.open()
    for addr, size in ranges:
        contents[addr] = os.urandom(size)
        io = vol.new_io(queue, addr, size, IoDir.WRITE, 0, 0)
        io.set_data(Data.from_bytes(contents[addr]))
        completion = Sync(io).submit()
        assert int(completion.results["err"]) == 0
    vol.close()

    tracing = True
    cache.flush()
    tracing = False

    assert sorted(core_writes) == sorted(ranges)

    core_bytes = core_ram.get_bytes()
    for addr, size in ranges:
        assert core_bytes[addr : addr + size] == contents[addr]

    cache.stop()


class HeldWritesDevice(TraceDevice):
    def __init__(self, vol, uuid=None):
        super().__init__(vol, uuid=uuid)
        self.hold = False
        self.held = []

    def do_forward_io(self, token, rw, addr, nbytes, offset):
        if self.hold and rw == IoDir.WRITE:
            self.held.append((token, rw, addr, nbytes, offset))
            return
        super().do_forward_io(token, rw, addr, nbytes, offset)

    def release(self):
        self.hold = False
        held, self.held = self.held, []
        for args in held:
            self.vol.do_forward_io(*args)


def test_flush_queue(pyocf_ctx):
    """
    Flushes started while another one runs wait for it and run in the order
    they were started; the interrupt ends only the interruptible ones waiting
    """
    pyocf_ctx.register_volume_type(HeldWritesDevice)

    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(50)), cache_mode=CacheMode.WB, metadata_volatile=True
    )
    devices = [HeldWritesDevice(RamVolume(S.from_MiB(100))) for _ in range(2)]
    cores = [Core.using_device(device, name=f"core{i}") for i, device in enumerate(devices)]
    for core in cores:
        cache.add_core(core)
    cache.set_cleaning_policy(CleaningPolicy.NOP)

    queue = cache.get_default_queue()
    for core in cores:
        Rio().target(CoreVolume(core)).bs(S.from_KiB(4)).readwrite(
            ReadWrite.WRITE
        ).size(S.from_MiB(10)).run([queue])

    order = []
    devices[0].hold = True
    cache.write_lock()

    first = OcfCompletion(
        [("core", c_void_p), ("priv", c_void_p), ("error", c_int)],
        callback=lambda c: order.append("first"),
    )
    cache.owner.lib.ocf_mngt_core_flush(cores[0].handle, False, first, None)
    while not devices[0].held:
        first.wait(0.01)

    second = OcfCompletion(
        [("core", c_void_p), ("priv", c_void_p), ("error", c_int)],
        callback=lambda c: order.append("second"),
    )
    cache.owner.lib.ocf_mngt_core_flush(cores[1].handle, False, second, None)
    interruptible = OcfCompletion(
        [("cache", c_void_p), ("priv", c_void_p), ("error", c_int)],
        callback=lambda c: order.append("interruptible"),
    )
    cache.owner.lib.ocf_mngt_cache_flush(cache.cache_handle, True, interruptible, None)

    assert not second.wait(0.5)
    assert not interruptible.completed()

    cache.owner.lib.ocf_mngt_cache_flush_interrupt(cache.cache_handle)
    assert interruptible.wait(5)
    assert (
        OcfErrorCode(abs(interruptible.results["error"]))
        == OcfErrorCode.OCF_ERR_FLUSHING_INTERRUPTED
    )
    assert not first.completed() and not second.completed()

    devices[0].release()
    assert first.wait(30) and second.wait(30)
    cache.write_unlock()

    assert order == ["interruptible", "first", "second"]
    assert first.results["error"] == 0
    assert second.results["error"] == 0
    assert cache.get_stats()["usage"]["dirty"]["value"] == 0

    cache.stop()


def test_flush_concurrent_writes(pyocf_ctx):
    """
    Writes to the lines a flush has collected, before and while it flushes
    them, end up on the core with their last data
    """
    block = int(S.from_KiB(4))
    blocks = 5120
    cache = Cache.start_on_device(
        RamVolume(S.from_MiB(50)), cache_mode=CacheMode.WB, metadata_volatile=True
    )
    core_ram = RamVolume(S.from_MiB(100))
    core = Core.using_device(core_ram)
    cache.add_core(core)
    cache.set_cleaning_policy(CleaningPolicy.NOP)

    vol = CoreVolume(core)
    queue = cache.get_default_queue()
    expected = {}

    def write(i):
        expected[i] = os.urandom(block)
        io = vol.new_io(queue, i * block, block, IoDir.WRITE, 0, 0)
        io.set_data(Data.from_bytes(expected[i]))
        assert int(Sync(io).submit().results["err"]) == 0

    vol.open()
    for i in range(blocks):
        write(i)

    cache.write_lock()
    flushed = OcfCompletion([("cache", c_void_p), ("priv", c_void_p), ("error", c_int)])
    cache.owner.lib.ocf_mngt_cache_flush(cache.cache_handle, False, flushed, None)
    rewrites = 0
    while not flushed.completed():
        write(random.randrange(blocks))
        rewrites += 1
    cache.write_unlock()
    assert flushed.results["error"] == 0
    assert rewrites > 0

    cache.flush()
    vol.close()

    core_bytes = core_ram.get_bytes()
    for i, content in expected.items():
        assert core_bytes[i * block : (i + 1) * block] == content, f"block {i}"

    cache.stop()
