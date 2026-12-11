#
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

import pytest

from pyocf.types.cache import (
    Cache,
    CacheMode,
    PrefetchPolicy,
    RegionParams,
)
from pyocf.types.core import Core
from pyocf.types.volume import RamVolume
from pyocf.types.volume_core import CoreVolume
from pyocf.utils import Size
from pyocf.types.shared import CacheLineSize, SeqCutOffPolicy, OcfError
from pyocf.rio import Rio, ReadWrite


PF_REGION_MASK = 1 << PrefetchPolicy.REGION

REGION_SIZE_DEFAULT = Size.from_KiB(32)
MAX_IO_SIZE_DEFAULT = Size.from_KiB(32)
STATS_BLOCK_SIZE = Size.from_KiB(4)

# Must match ocf/inc/prefetch/region.h; the bounds and out-of-range tests fail
# if a range there changes but not here.
REGION_SIZE_MIN = Size.from_KiB(4)
REGION_SIZE_MAX = Size.from_MiB(2)
MAX_IO_SIZE_MIN = Size.from_KiB(4)
MAX_IO_SIZE_MAX = Size.from_MiB(2)
REGION_COUNT_MIN = 1
REGION_COUNT_DEFAULT = 1
REGION_COUNT_MAX = 64
# OCF_PF_MAX_TOTAL: region_count * region_size is refused above it
PF_MAX_TOTAL = Size.from_MiB(8)


def setup_cache_core(pyocf_ctx, cache_line_size=CacheLineSize.LINE_4KiB,
                     region_size=None, max_io_size=None, region_count=None,
                     mask=PF_REGION_MASK):
    cache = Cache.start_on_device(RamVolume(Size.from_MiB(50)),
                                  cache_mode=CacheMode.WT,
                                  cache_line_size=cache_line_size)
    core = Core.using_device(RamVolume(Size.from_MiB(100)))
    cache.add_core(core)

    # Sequential cutoff would bypass the cache, and the prefetcher with it
    cache.set_seq_cut_off_policy(SeqCutOffPolicy.NEVER)
    cache.set_prefetch_policy(mask)
    if region_size is not None:
        cache.set_prefetch_param(PrefetchPolicy.REGION,
                                 RegionParams.SIZE, int(region_size))
    if max_io_size is not None:
        cache.set_prefetch_param(PrefetchPolicy.REGION,
                                 RegionParams.MAX_IO_SIZE, int(max_io_size))
    if region_count is not None:
        cache.set_prefetch_param(PrefetchPolicy.REGION,
                                 RegionParams.COUNT, region_count)

    return cache, core, CoreVolume(core), cache.get_default_queue()


def region_stats(cache):
    """Requests and 4 KiB blocks the region prefetcher accounted for."""
    stats = cache.get_stats()
    pf = stats["prefetch"]["policy"][PrefetchPolicy.REGION]
    return {
        "reqs": stats["req"]["prefetch"][PrefetchPolicy.REGION]["value"],
        "core_rd": pf["core_rd"]["value"],
        "cache_wr": pf["cache_wr"]["value"],
    }


def read(vol, queue, offset, size):
    rio = (Rio().target(vol).bs(size).size(size).offset(offset)
           .readwrite(ReadWrite.READ))
    rio.run([queue])
    queue.settle()
    # A prefetch's cache write completes after the read that triggered it
    vol.parent.cache.settle()


def blocks(lines, cls):
    """Cache lines expressed in the 4 KiB units the statistics use."""
    return lines * int(cls) // int(STATS_BLOCK_SIZE)


def test_prefetch_region_params_default(pyocf_ctx):
    """Check the default region size, region count and maximum IO size."""
    cache = Cache.start_on_device(RamVolume(Size.from_MiB(50)),
                                  cache_mode=CacheMode.WT)

    assert cache.get_prefetch_param(
        PrefetchPolicy.REGION, RegionParams.SIZE
    ) == int(REGION_SIZE_DEFAULT)
    assert cache.get_prefetch_param(
        PrefetchPolicy.REGION, RegionParams.MAX_IO_SIZE
    ) == int(MAX_IO_SIZE_DEFAULT)
    assert cache.get_prefetch_param(
        PrefetchPolicy.REGION, RegionParams.COUNT
    ) == REGION_COUNT_DEFAULT


@pytest.mark.parametrize("param,value", [
    # sizes are powers of two, so only the range check can refuse them
    (RegionParams.SIZE, int(REGION_SIZE_MIN) // 2),
    (RegionParams.SIZE, 2 * int(REGION_SIZE_MAX)),
    # at 0, (region_count - 1) in the span arithmetic would underflow
    (RegionParams.COUNT, REGION_COUNT_MIN - 1),
    (RegionParams.COUNT, REGION_COUNT_MAX + 1),
    (RegionParams.MAX_IO_SIZE, int(MAX_IO_SIZE_MIN) - 1),
    (RegionParams.MAX_IO_SIZE, int(MAX_IO_SIZE_MAX) + 1),
])
def test_prefetch_region_param_out_of_range(pyocf_ctx, param, value):
    """Check that a value just outside a parameter's range is refused and the
    previous value is kept."""
    cache = Cache.start_on_device(RamVolume(Size.from_MiB(50)),
                                  cache_mode=CacheMode.WT)
    before = cache.get_prefetch_param(PrefetchPolicy.REGION, param)

    with pytest.raises(OcfError):
        cache.set_prefetch_param(PrefetchPolicy.REGION, param, value)

    assert cache.get_prefetch_param(PrefetchPolicy.REGION, param) == before


def test_prefetch_region_size_must_be_power_of_two(pyocf_ctx):
    """Check that a region size that is not a power of two is refused."""
    cache = Cache.start_on_device(RamVolume(Size.from_MiB(50)),
                                  cache_mode=CacheMode.WT)

    with pytest.raises(OcfError):
        cache.set_prefetch_param(PrefetchPolicy.REGION,
                                 RegionParams.SIZE, int(Size.from_KiB(12)))

    # a refused set keeps the previous value
    assert cache.get_prefetch_param(
        PrefetchPolicy.REGION, RegionParams.SIZE
    ) == int(REGION_SIZE_DEFAULT)


@pytest.mark.parametrize("param,lo,hi", [
    (RegionParams.SIZE, REGION_SIZE_MIN, REGION_SIZE_MAX),
    (RegionParams.COUNT, REGION_COUNT_MIN, REGION_COUNT_MAX),
    (RegionParams.MAX_IO_SIZE, MAX_IO_SIZE_MIN, MAX_IO_SIZE_MAX),
])
def test_prefetch_region_param_bounds_are_inclusive(pyocf_ctx, param, lo, hi):
    """Check that both ends of each parameter's range are accepted."""
    cache = Cache.start_on_device(RamVolume(Size.from_MiB(50)),
                                  cache_mode=CacheMode.WT)

    for value in (lo, hi):
        cache.set_prefetch_param(PrefetchPolicy.REGION, param, int(value))
        assert cache.get_prefetch_param(
            PrefetchPolicy.REGION, param
        ) == int(value)


@pytest.mark.parametrize("cls", [CacheLineSize.LINE_4KiB, CacheLineSize.LINE_8KiB])
def test_prefetch_region_completes_from_its_start(pyocf_ctx, cls):
    """Check that a read at a region's start prefetches the rest of it."""
    region = Size.from_KiB(32)
    cache, core, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                               region_size=region)
    region_lines = int(region) // int(cls)

    read(vol, queue, offset=Size(0), size=Size(int(cls)))

    stats = region_stats(cache)
    assert stats["reqs"] == 1, "one gap, so one prefetch request"
    assert stats["core_rd"] == blocks(region_lines - 1, cls)
    assert stats["cache_wr"] == blocks(region_lines - 1, cls)


@pytest.mark.parametrize("cls", [CacheLineSize.LINE_4KiB, CacheLineSize.LINE_8KiB])
def test_prefetch_region_completes_on_both_sides(pyocf_ctx, cls):
    """Check that a read inside a region prefetches both sides of it."""
    region = Size.from_KiB(32)
    cache, core, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                               region_size=region)
    region_lines = int(region) // int(cls)
    assert region_lines >= 4, "test needs room on both sides"

    # Read one line, two lines into the region.
    read(vol, queue, offset=Size(2 * int(cls)), size=Size(int(cls)))

    stats = region_stats(cache)
    assert stats["reqs"] == 2, "a gap before and a gap after the request"
    assert stats["core_rd"] == blocks(region_lines - 1, cls)
    assert stats["cache_wr"] == blocks(region_lines - 1, cls)


def test_prefetch_region_does_not_refetch_a_complete_region(pyocf_ctx):
    """Check that reads into a complete region prefetch nothing."""
    cls = CacheLineSize.LINE_4KiB
    region = Size.from_KiB(32)
    cache, core, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                               region_size=region)

    read(vol, queue, offset=Size(0), size=Size(int(cls)))
    after_first = region_stats(cache)

    for line in range(1, int(region) // int(cls)):
        read(vol, queue, offset=Size(line * int(cls)), size=Size(int(cls)))

    assert region_stats(cache) == after_first


def test_prefetch_region_straddling_request_completes_both_regions(pyocf_ctx):
    """Check that a read across a region boundary completes both regions."""
    cls = CacheLineSize.LINE_4KiB
    region = Size.from_KiB(32)
    cache, core, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                               region_size=region)
    region_lines = int(region) // int(cls)

    # One line on each side of the first region boundary
    read(vol, queue, offset=Size(int(region) - int(cls)),
         size=Size(2 * int(cls)))

    stats = region_stats(cache)
    assert stats["reqs"] == 2, "a gap in each of the two regions"
    assert stats["cache_wr"] == blocks(2 * region_lines - 2, cls)


def test_prefetch_region_leaves_large_requests_alone(pyocf_ctx):
    """Check that a request above max_io_size prefetches nothing."""
    cache, core, vol, queue = setup_cache_core(
        pyocf_ctx, region_size=Size.from_KiB(32),
        max_io_size=Size.from_KiB(32))

    read(vol, queue, offset=Size(0), size=Size.from_KiB(64))

    assert region_stats(cache)["reqs"] == 0


def test_prefetch_region_max_io_size_boundary_is_inclusive(pyocf_ctx):
    """Check that a request of exactly max_io_size still prefetches."""
    cls = CacheLineSize.LINE_4KiB
    cache, core, vol, queue = setup_cache_core(
        pyocf_ctx, cache_line_size=cls, region_size=Size.from_KiB(64),
        max_io_size=Size.from_KiB(32))

    read(vol, queue, offset=Size(0), size=Size.from_KiB(32))

    # The request covers half of the 64 KiB region; the rest is one run
    stats = region_stats(cache)
    assert stats["reqs"] == 1
    assert stats["cache_wr"] == blocks(int(Size.from_KiB(32)) // int(cls), cls)


def test_prefetch_region_at_or_below_cache_line_is_a_noop(pyocf_ctx):
    """At region_count 1, a region within one cache line adds nothing."""
    cls = CacheLineSize.LINE_64KiB
    cache, core, vol, queue = setup_cache_core(
        pyocf_ctx, cache_line_size=cls, region_size=Size.from_KiB(32),
        max_io_size=Size.from_KiB(32))

    read(vol, queue, offset=Size(0), size=Size.from_KiB(4))

    assert region_stats(cache)["reqs"] == 0


def test_prefetch_region_count_total_ceiling_is_inclusive(pyocf_ctx):
    """region_count * region_size may reach OCF_PF_MAX_TOTAL, not exceed it."""
    cache = Cache.start_on_device(RamVolume(Size.from_MiB(50)),
                                  cache_mode=CacheMode.WT)
    region = REGION_SIZE_MAX
    fits = int(PF_MAX_TOTAL) // int(region)           # 4 at 2 MiB regions

    cache.set_prefetch_param(PrefetchPolicy.REGION,
                             RegionParams.SIZE, int(region))
    cache.set_prefetch_param(PrefetchPolicy.REGION,
                             RegionParams.COUNT, fits)
    assert cache.get_prefetch_param(
        PrefetchPolicy.REGION, RegionParams.COUNT) == fits

    with pytest.raises(OcfError):
        cache.set_prefetch_param(PrefetchPolicy.REGION,
                                 RegionParams.COUNT, fits + 1)
    assert cache.get_prefetch_param(
        PrefetchPolicy.REGION, RegionParams.COUNT) == fits


def test_prefetch_region_count_ceiling_is_checked_from_either_side(pyocf_ctx):
    """A region size too big for the current count is refused too."""
    cache = Cache.start_on_device(RamVolume(Size.from_MiB(50)),
                                  cache_mode=CacheMode.WT)

    # 8 * 32 KiB is well inside the ceiling
    cache.set_prefetch_param(PrefetchPolicy.REGION, RegionParams.COUNT, 8)

    # ... 8 * 2 MiB is not
    with pytest.raises(OcfError):
        cache.set_prefetch_param(PrefetchPolicy.REGION,
                                 RegionParams.SIZE, int(REGION_SIZE_MAX))
    assert cache.get_prefetch_param(
        PrefetchPolicy.REGION, RegionParams.SIZE) == int(REGION_SIZE_DEFAULT)

    # lowering the count first lets it through
    cache.set_prefetch_param(PrefetchPolicy.REGION, RegionParams.COUNT, 2)
    cache.set_prefetch_param(PrefetchPolicy.REGION,
                             RegionParams.SIZE, int(REGION_SIZE_MAX))
    assert cache.get_prefetch_param(
        PrefetchPolicy.REGION, RegionParams.SIZE) == int(REGION_SIZE_MAX)


def test_prefetch_region_count_reaches_the_next_regions(pyocf_ctx):
    """Check that region_count 3 fetches the rest of the read's region and
    the next two, as one request."""
    region_count = 3
    cls = CacheLineSize.LINE_4KiB
    region = Size.from_KiB(32)
    region_lines = int(region) // int(cls)

    cache, _, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                            region_size=region,
                                            region_count=region_count)
    read(vol, queue, offset=Size(0), size=Size(int(cls)))

    stats = region_stats(cache)
    assert stats["reqs"] == 1
    assert stats["core_rd"] == blocks(
        region_lines - 1 + (region_count - 1) * region_lines, cls)
    assert stats["cache_wr"] == stats["core_rd"]


def test_prefetch_region_count_skips_regions_already_cached(pyocf_ctx):
    """A second read within the span fetches only what the first did not."""
    cls = CacheLineSize.LINE_4KiB
    region = Size.from_KiB(32)
    region_lines = int(region) // int(cls)

    cache, _, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                            region_size=region,
                                            region_count=3)

    read(vol, queue, offset=Size(0), size=Size(int(cls)))
    first = region_stats(cache)
    assert first["reqs"] == 1, "regions 0, 1 and 2, as one run"

    # Span: regions 1-3, of which only 3 is missing
    read(vol, queue, offset=Size(int(region)), size=Size(int(cls)))

    stats = region_stats(cache)
    assert stats["reqs"] - first["reqs"] == 1
    assert stats["core_rd"] - first["core_rd"] == blocks(region_lines, cls)


def test_prefetch_region_count_stops_at_the_end_of_the_core(pyocf_ctx):
    """The span is clamped to the end of the core."""
    cls = CacheLineSize.LINE_4KiB
    region = Size.from_KiB(32)
    region_lines = int(region) // int(cls)
    core_size = Size.from_MiB(100)

    cache, _, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                            region_size=region,
                                            region_count=17)

    # the core's last line
    read(vol, queue, offset=Size(int(core_size) - int(cls)), size=Size(int(cls)))

    stats = region_stats(cache)
    assert stats["reqs"] == 1
    assert stats["core_rd"] == blocks(region_lines - 1, cls)


def test_prefetch_region_count_below_the_cache_line(pyocf_ctx):
    """A region smaller than the cache line counts as one line. Floored to
    zero lines instead, it would make the region mask cover the whole core."""
    cls = CacheLineSize.LINE_64KiB
    cache, _, vol, queue = setup_cache_core(
        pyocf_ctx, cache_line_size=cls, region_size=Size.from_KiB(32),
        max_io_size=Size.from_KiB(32), region_count=5)

    read(vol, queue, offset=Size(0), size=Size.from_KiB(4))

    stats = region_stats(cache)
    assert stats["reqs"] == 1, "the next four lines, one run"
    assert stats["core_rd"] == blocks(4, cls)
