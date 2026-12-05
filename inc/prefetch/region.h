/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __OCF_PREFETCH_REGION_H__
#define __OCF_PREFETCH_REGION_H__

/**
 * @file
 * @brief Region prefetch policy API
 */

enum ocf_prefetch_region_parameters {
	ocf_pf_region_size,
	ocf_pf_region_count,
	ocf_pf_region_max_io_size,
};

/**
 * @name Region prefetch policy parameters
 * @{
 */

/**
 * Region size - the aligned span around a demand read that the policy completes.
 * Has to be a power of two.
 */
/** Region size minimum value (bytes) */
#define OCF_PF_REGION_SIZE_MIN		(4 * KiB)
/** Region size maximum value (bytes) */
#define OCF_PF_REGION_SIZE_MAX		(2 * MiB)
/** Region size default value (bytes) */
#define OCF_PF_REGION_SIZE_DEFAULT	(32 * KiB)

/**
 * Region count - how many regions to fetch in total, counting the one the
 * demand read falls in and moving forward.
 * (region_size * region_count) must not exceed OCF_PF_MAX_TOTAL value
 */
/** Region count minimum value (regions) */
#define OCF_PF_REGION_COUNT_MIN		1
/** Region count maximum value (regions) */
#define OCF_PF_REGION_COUNT_MAX		64
/** Region count default value (regions) */
#define OCF_PF_REGION_COUNT_DEFAULT	1

/**
 * Maximum IO size - requests larger than this are left alone.
 * Large reads are mostly sequential streams that readahead already extends.
 */
/** Maximum IO size minimum value (bytes) */
#define OCF_PF_REGION_MAX_IO_SIZE_MIN		(4 * KiB)
/** Maximum IO size maximum value (bytes) */
#define OCF_PF_REGION_MAX_IO_SIZE_MAX		(2 * MiB)
/** Maximum IO size default value (bytes) */
#define OCF_PF_REGION_MAX_IO_SIZE_DEFAULT	(32 * KiB)

/**
 * @}
 */

#endif /* __OCF_PREFETCH_REGION_H__ */
