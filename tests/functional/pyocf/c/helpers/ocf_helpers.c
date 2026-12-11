/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf_helpers.h"
#include "ocf/ocf.h"
#include "../src/ocf/ocf_def_priv.h"

uint64_t ocf_env_tick_count_offset = 0;

bool ocf_is_block_size_4k(void)
{
#ifdef OCF_BLOCK_SIZE_4K
	return true;
#else
	return false;
#endif
}

/* The pyocf statistics structures are hand-written ctypes mirrors of the C
 * structs that the ocf_stats_collect_* calls fill in. Nothing links the two,
 * so when a field is added on the C side the mirror silently becomes too
 * short and the collect call writes past the end of the caller's buffer -
 * which shows up as a segmentation fault somewhere unrelated rather than as a
 * failing assertion. Report the real sizes so the mirrors can be checked
 * directly; see tests/basic/test_stats_bindings.py.
 */
size_t ocf_sizeof_stats_usage(void)
{
	return sizeof(struct ocf_stats_usage);
}

size_t ocf_sizeof_stats_requests(void)
{
	return sizeof(struct ocf_stats_requests);
}

size_t ocf_sizeof_stats_blocks(void)
{
	return sizeof(struct ocf_stats_blocks);
}

size_t ocf_sizeof_stats_prefetch(void)
{
	return sizeof(struct ocf_stats_prefetch);
}

size_t ocf_sizeof_stats_errors(void)
{
	return sizeof(struct ocf_stats_errors);
}
