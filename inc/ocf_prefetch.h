/*
 * Copyright(c) 2021-2024 Huawei Technologies Co., Ltd.
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __OCF_PREFETCH_H__
#define __OCF_PREFETCH_H__

#include "ocf_def.h"

/*
 * Prefetch policy id
 */
typedef enum {
	ocf_pf_none = -1,
	ocf_pf_readahead = 0,
	ocf_pf_region,
	ocf_pf_num,
} ocf_pf_id_t;

/* What a demand request did with a prefetched cache line it claimed. A
 * prefetched line leaves the prefetch IO class either because a request
 * claimed it, in one of these ways, or because it was evicted unclaimed.
 */
typedef enum {
	/** Read out of the cache: line was actually used */
	ocf_pf_claim_cache_read = 0,
	/** Pass-through read: the request reached the core regardless */
	ocf_pf_claim_pass_through,
	/** Partial read miss: the whole request was fetched from the core */
	ocf_pf_claim_partial_miss,
	/** Write hit: the prefetched bytes were overwritten, not read */
	ocf_pf_claim_write,
	/** Claimed before prefetch filled it: the line was mapped but those
	 *  blocks were not valid yet - data fetched from the core anyway
	 */
	ocf_pf_claim_unfilled,

	ocf_pf_claim_num,
} ocf_pf_claim_t;

typedef uint8_t ocf_pf_mask_t;

/* The bitmask must fit all the values of ocf_pf_id_t */
_Static_assert(OCF_BITWIDTH(ocf_pf_mask_t) >= ocf_pf_num,
	       "Not enough bits in ocf_pf_mask_t to store "
	       "all the values of ocf_pf_id_t enum");

/* Make sure every policy has its own IO class.
 * Adding a policy without widening the block makes the
 * new policy write outside of cache->user_parts[] array.
 */
_Static_assert(OCF_USER_IO_CLASS_MAX - OCF_IO_CLASS_PREFETCH_FIRST == ocf_pf_num,
	       "Every prefetch policy needs an IO class of its own");

#define OCF_PF_MASK_DEFAULT 0

#endif /* __OCF_PREFETCH_H__ */
