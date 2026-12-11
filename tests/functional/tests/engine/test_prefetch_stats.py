#
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

import pytest

from pyocf.rio import Rio, ReadWrite
from pyocf.types.cache import CacheMode, PrefetchPolicy, ReadaheadParams
from pyocf.types.shared import CacheLineSize, OcfError
from pyocf.utils import Size
from tests.engine.test_prefetch_region import (
    PF_REGION_MASK,
    blocks,
    read,
    setup_cache_core,
)

CLS = CacheLineSize.LINE_4KiB
LINE = int(CLS)
REGION_LINES = 8  # the default 32 KiB region, at 4 KiB lines
CLAIM_CACHE_READ, CLAIM_PASS_THROUGH, CLAIM_PARTIAL_MISS, CLAIM_WRITE = 0, 1, 2, 3
PF_READAHEAD_MASK = 1 << PrefetchPolicy.READAHEAD

# IO class per policy; see OCF_IO_CLASS_PREFETCH_FIRST in ocf/inc/ocf_def.h
IO_CLASS_PREFETCH_FIRST = 33
IO_CLASS_READAHEAD = IO_CLASS_PREFETCH_FIRST + PrefetchPolicy.READAHEAD
IO_CLASS_REGION = IO_CLASS_PREFETCH_FIRST + PrefetchPolicy.REGION


def write(vol, queue, offset, size):
    rio = (Rio().target(vol).bs(size).size(size).offset(offset)
           .readwrite(ReadWrite.WRITE))
    rio.run([queue])
    queue.settle()


def region_pf(cache):
    cache.settle()
    return cache.get_stats()["prefetch"]["policy"][PrefetchPolicy.REGION]


def claimed(pf, kind):
    return pf["claimed"][kind]["value"]


def ledger_holds(pf):
    """Claimed, evicted unclaimed and outstanding add up to what was written
    to the cache."""
    total = sum(c["value"] for c in pf["claimed"])
    return total + pf["evicted"]["value"] + pf["outstanding"]["value"] == pf["cache_wr"]["value"]


def prefetch_one_region(pyocf_ctx):
    """Read line 0: the region policy prefetches lines 1-7, unclaimed."""
    cache, core, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=CLS)
    read(vol, queue, offset=Size(0), size=Size(LINE))
    pf = region_pf(cache)
    assert pf["cache_wr"]["value"] == REGION_LINES - 1
    assert pf["outstanding"]["value"] == REGION_LINES - 1
    return cache, vol, queue


def test_prefetch_stats_read_claims_a_line(pyocf_ctx):
    """A read hit claims a prefetched line as used."""
    cache, vol, queue = prefetch_one_region(pyocf_ctx)

    read(vol, queue, offset=Size(LINE), size=Size(LINE))

    pf = region_pf(cache)
    assert claimed(pf, CLAIM_CACHE_READ) == 1
    assert pf["outstanding"]["value"] == REGION_LINES - 2
    assert pf["used_coverage"]["value"] == 1
    assert ledger_holds(pf)


def test_prefetch_stats_write_claims_a_line(pyocf_ctx):
    """A write claims a prefetched line, adding nothing to coverage."""
    cache, vol, queue = prefetch_one_region(pyocf_ctx)

    write(vol, queue, offset=Size(LINE), size=Size(LINE))

    pf = region_pf(cache)
    assert claimed(pf, CLAIM_WRITE) == 1
    assert claimed(pf, CLAIM_CACHE_READ) == 0
    assert pf["used_coverage"]["value"] == 0
    assert ledger_holds(pf)


def test_prefetch_stats_partial_miss_claims_a_line(pyocf_ctx):
    """A read over a prefetched and a missing line goes to the core whole:
    the prefetched one counts as predicted, not used."""
    cache, vol, queue = prefetch_one_region(pyocf_ctx)

    # line 7 (prefetched) and line 8 (the next region, missing)
    read(vol, queue, offset=Size((REGION_LINES - 1) * LINE), size=Size(2 * LINE))

    pf = region_pf(cache)
    assert claimed(pf, CLAIM_PARTIAL_MISS) == 1
    assert pf["predicted_coverage"]["value"] > pf["used_coverage"]["value"]
    assert ledger_holds(pf)


def test_prefetch_stats_pass_through_claims_a_line(pyocf_ctx):
    """In pass-through a read of a prefetched line still goes to the core."""
    cache, vol, queue = prefetch_one_region(pyocf_ctx)
    cache.change_cache_mode(CacheMode.PT)

    read(vol, queue, offset=Size(LINE), size=Size(LINE))

    pf = region_pf(cache)
    assert claimed(pf, CLAIM_PASS_THROUGH) == 1
    assert ledger_holds(pf)


def test_prefetch_stats_amplification(pyocf_ctx):
    """Prefetch core reads per demand core read: one line read, seven
    prefetched."""
    cache, vol, queue = prefetch_one_region(pyocf_ctx)

    pf = region_pf(cache)
    assert pf["core_rd"]["value"] == REGION_LINES - 1
    assert pf["amplification"]["fraction"] == (REGION_LINES - 1) * 10000


def test_prefetch_stats_eviction_and_displacement(pyocf_ctx):
    """Prefetching across a core twice the cache's size evicts unclaimed lines
    and displaces demand ones."""
    cache, core, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=CLS)
    for offset in range(0, int(Size.from_MiB(100)), REGION_LINES * LINE):
        read(vol, queue, offset=Size(offset), size=Size(LINE))

    pf = region_pf(cache)
    assert pf["evicted"]["value"] > 0
    assert pf["displaced"]["value"] > 0
    assert ledger_holds(pf)


def test_prefetch_stats_per_policy_and_total(pyocf_ctx):
    """Check that each policy's work is counted under its own id, and the totals
    are the sum."""
    cache, core, vol, queue = setup_cache_core(
        pyocf_ctx, region_size=Size.from_KiB(32),
        mask=PF_REGION_MASK | PF_READAHEAD_MASK)
    cache.set_prefetch_param(PrefetchPolicy.READAHEAD,
                             ReadaheadParams.THRESHOLD, 0)

    rio = (Rio().target(vol).bs(Size.from_KiB(4)).size(Size.from_MiB(2))
           .readwrite(ReadWrite.READ))
    rio.run([queue])
    queue.settle()
    cache.settle()

    stats = cache.get_stats()
    for policy in (PrefetchPolicy.READAHEAD, PrefetchPolicy.REGION):
        assert stats["req"]["prefetch"][policy]["value"] > 0
        assert stats["prefetch"]["policy"][policy]["cache_wr"]["value"] > 0

    # Both totals are the sum over policies
    total = sum(stats["prefetch"]["policy"][p]["cache_wr"]["value"]
                for p in PrefetchPolicy)
    assert stats["prefetch"]["total"]["cache_wr"]["value"] == total
    assert stats["block"]["prefetch_cache_wr"]["value"] == total


@pytest.mark.parametrize("cls", [
    CacheLineSize.LINE_4KiB, CacheLineSize.LINE_8KiB, CacheLineSize.LINE_16KiB,
    CacheLineSize.LINE_32KiB, CacheLineSize.LINE_64KiB,
])
def test_prefetch_stats_coverage_is_a_share(pyocf_ctx, cls):
    """A claim adds a whole line to the ledger but only the bytes read to the
    coverage, so 4 KiB claims of larger lines keep coverage within 100%."""
    # Bigger than any cache line, or nothing is prefetched
    region = Size.from_KiB(256)
    page = Size.from_KiB(4)
    regions = 4
    cache, core, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                               region_size=region,
                                               max_io_size=region)

    # The first read of each region triggers the prefetch; the rest claim it
    # 4 KiB at a time
    for i in range(regions):
        base = i * int(region)
        read(vol, queue, offset=Size(base), size=page)
        for off in range(int(page), int(region), int(page)):
            read(vol, queue, offset=Size(base + off), size=page)

    pf = cache.get_stats()["prefetch"]["policy"][PrefetchPolicy.REGION]
    used = pf["used_coverage"]
    predicted = pf["predicted_coverage"]

    # fraction is percent x100, so 10000 is 100%
    assert 0 < used["fraction"] <= 10000, (
        f"used coverage {used['fraction'] / 100}% is not a share "
        f"at a {cls // 1024} KiB line"
    )
    assert used["fraction"] <= predicted["fraction"] <= 10000, (
        f"predicted coverage {predicted['fraction'] / 100}% is not a share "
        f"at a {cls // 1024} KiB line, or is below used coverage"
    )

    # The ledger counts whole lines: above 4 KiB lines, claimed exceeds used
    claimed_used = claimed(pf, CLAIM_CACHE_READ)
    assert claimed_used >= used["value"]
    if int(cls) > int(Size.from_KiB(4)):
        assert claimed_used > used["value"]


def test_prefetch_io_class_per_policy(pyocf_ctx):
    """Check that a policy's lines and stats stay in its own IO class and slot."""
    cls = CacheLineSize.LINE_4KiB
    region = Size.from_KiB(32)
    cache, core, vol, queue = setup_cache_core(pyocf_ctx, cache_line_size=cls,
                                               region_size=region)
    region_lines = int(region) // int(cls)

    read(vol, queue, offset=Size(0), size=Size(int(cls)))

    region_class = cache.get_ioclass_stats(IO_CLASS_REGION)
    readahead_class = cache.get_ioclass_stats(IO_CLASS_READAHEAD)

    assert region_class["usage"]["occupancy"]["value"] == region_lines - 1
    assert readahead_class["usage"]["occupancy"]["value"] == 0
    assert region_class["prefetch"]["policy"][PrefetchPolicy.REGION]["cache_wr"][
        "value"] == blocks(region_lines - 1, cls)

    stats = cache.get_stats()
    assert stats["req"]["prefetch"][PrefetchPolicy.READAHEAD]["value"] == 0
    assert stats["prefetch"]["policy"][PrefetchPolicy.READAHEAD]["core_rd"]["value"] == 0
    assert stats["prefetch"]["policy"][PrefetchPolicy.READAHEAD]["cache_wr"]["value"] == 0


@pytest.mark.parametrize("io_class,name", [
    (IO_CLASS_READAHEAD, "prefetch-readahead"),
    (IO_CLASS_REGION, "prefetch-region"),
])
def test_prefetch_io_class_name_reserved(pyocf_ctx, io_class, name):
    """A prefetch IO class can be reconfigured, but not renamed."""
    cache, core, vol, queue = setup_cache_core(pyocf_ctx)

    cache.configure_partition(part_id=io_class, name=name, max_size=50, priority=7)
    with pytest.raises(OcfError):
        cache.configure_partition(part_id=io_class, name="renamed", max_size=50,
                                  priority=7)

    info = cache.get_partition_info(io_class)
    assert info["_name"] == name
    assert info["_max_size"] == 50
