#
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

from ctypes import sizeof

import pytest

from pyocf.helpers import stats_struct_sizes
from pyocf.types.stats.shared import (
    UsageStats,
    RequestsStats,
    BlocksStats,
    PrefetchStats,
    ErrorsStats,
)


MIRRORS = {
    "usage": UsageStats,
    "requests": RequestsStats,
    "blocks": BlocksStats,
    "prefetch": PrefetchStats,
    "errors": ErrorsStats,
}


@pytest.mark.parametrize("name", sorted(MIRRORS))
def test_stats_struct_mirror_size(pyocf_ctx, name):
    """Check that each ctypes stats mirror is as big as its C struct: a short
    one lets a collect call overrun it, crashing some unrelated test."""
    expected = stats_struct_sizes()[name]
    actual = sizeof(MIRRORS[name])

    assert actual == expected, (
        f"{MIRRORS[name].__name__} is {actual} bytes, the C struct {expected}"
    )
