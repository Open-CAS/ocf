/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __OCF_PREFETCH_REGION_PRIV_H__
#define __OCF_PREFETCH_REGION_PRIV_H__

#include "ocf_prefetch_priv.h"
#include "ocf/ocf_types.h"
#include "ocf_env.h"

struct ocf_pf_region_policy_config {
	uint32_t region_size;	/* in bytes, a power of two */
	uint32_t region_count;	/* number of regions */
	uint32_t max_io_size;	/* in bytes */
};

void ocf_pf_region_setup(ocf_cache_t cache);
void ocf_pf_region_get_range(struct ocf_request *req,
		struct ocf_pf_range *range);
int ocf_pf_region_set_param(ocf_cache_t cache, uint32_t param_id,
		uint32_t param_value);
int ocf_pf_region_get_param(ocf_cache_t cache, uint32_t param_id,
		uint32_t *param_value);

#endif /* __OCF_PREFETCH_REGION_PRIV_H__ */
