/*
 * Copyright(c) 2022-2024 Huawei Technologies
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../ocf_cache_priv.h"
#include "../ocf_core_priv.h"
#include "../ocf_def_priv.h"
#include "../ocf_request.h"
#include "../engine/engine_common.h"
#include "../engine/engine_prefetch.h"
#include "../utils/utils_cache_line.h"
#include "ocf_env.h"
#include "ocf_prefetch_priv.h"
#include "ocf_prefetch_readahead_priv.h"
#include "ocf_prefetch_region_priv.h"

struct ocf_pf_ops {
	void (*setup)(ocf_cache_t cache);
	int (*init)(ocf_core_t core);
	void (*deinit)(ocf_core_t core);
	void (*get_range)(struct ocf_request *req, struct ocf_pf_range *range);
	int (*set_param)(ocf_cache_t cache, uint32_t param_id,
			uint32_t param_value);
	int (*get_param)(ocf_cache_t cache, uint32_t param_id,
			uint32_t *param_value);
};

static struct ocf_pf_ops ocf_pf_ops[ocf_pf_num] = {
	[ocf_pf_readahead] = {
		.setup = ocf_pf_readahead_setup,
		.init = ocf_pf_readahead_init,
		.deinit = ocf_pf_readahead_deinit,
		.get_range = ocf_pf_readahead_get_range,
		.set_param = ocf_pf_readahead_set_param,
		.get_param = ocf_pf_readahead_get_param,
	},
	[ocf_pf_region] = {
		.setup = ocf_pf_region_setup,
		.get_range = ocf_pf_region_get_range,
		.set_param = ocf_pf_region_set_param,
		.get_param = ocf_pf_region_get_param,
	},
};

static void _ocf_prefetch_complete(struct ocf_request *req, int error)
{
	ocf_req_put(req);
}

/* Core line is worth prefetching if it's not within the range that the
 * triggering request is fetching itself, and it's not already in cache.
 */
static bool ocf_pf_line_wanted(struct ocf_request *req, uint64_t core_line)
{
	if (core_line >= req->core_line_first && core_line <= req->core_line_last)
		return false;

	return !ocf_metadata_is_hit_no_lock(req->cache, ocf_core_get_id(req->core), core_line);
}

static bool ocf_pf_next_sub_range_miss(struct ocf_request *req,
		struct ocf_pf_range *range, struct ocf_pf_range *sub_range,
		uint32_t max_lines)
{
	uint64_t curr, end;
	uint64_t first_miss, last_miss;

	curr = sub_range->core_line_first + sub_range->core_line_count;
	end = range->core_line_first + range->core_line_count;

	for (; curr < end; curr++) {
		if (ocf_pf_line_wanted(req, curr))
			break;
	}

	if (curr >= end)
		return false;

	first_miss = curr;
	last_miss = curr;

	curr += 1;
	end = OCF_MIN(end, first_miss + max_lines);

	for (; curr < end; curr++) {
		if (!ocf_pf_line_wanted(req, curr))
			break;

		last_miss = curr;
	}

	sub_range->core_line_first = first_miss;
	sub_range->core_line_count = last_miss - first_miss + 1;

	return true;
}

static void ocf_prefetch_range(struct ocf_request *req, ocf_pf_id_t pf_id,
		struct ocf_pf_range *range)
{
	struct ocf_request *prefetch_req = NULL;
	ocf_cache_t cache = req->cache;
	uint64_t volume_length_cl = ocf_bytes_2_lines(cache,
			ocf_volume_get_length(&req->core->volume));
	uint32_t max_total_cl = ocf_bytes_2_lines(cache, OCF_PF_MAX_TOTAL);
	struct ocf_pf_range sub_range = {
		.core_line_first = range->core_line_first,
		.core_line_count = 0,
	};
	uint32_t total_cl = 0, curmax_cl = 0;
	uint64_t addr;
	uint32_t bytes;

	if (unlikely(range->core_line_first >= volume_length_cl))
		return;

	range->core_line_count = OCF_MIN(range->core_line_count,
			volume_length_cl - range->core_line_first);

	curmax_cl = OCF_MIN(range->core_line_count, max_total_cl);
	while (ocf_pf_next_sub_range_miss(req, range, &sub_range, curmax_cl)) {
		addr = ocf_lines_2_bytes(cache, sub_range.core_line_first);
		bytes = ocf_lines_2_bytes(cache, sub_range.core_line_count);
		prefetch_req = ocf_req_new_extended(req->io_queue, req->core,
				addr, bytes, OCF_READ);
		if (unlikely(!prefetch_req))
			break;

		prefetch_req->part_id = ocf_pf_id_to_part(pf_id);
		prefetch_req->io.io_class = ocf_pf_id_to_part(pf_id);
		prefetch_req->io.pf_id = pf_id;
		prefetch_req->complete = _ocf_prefetch_complete;

		ocf_prefetch_read(prefetch_req);

		total_cl += sub_range.core_line_count;
		if (total_cl >= max_total_cl)
			break;

		curmax_cl = OCF_MIN(curmax_cl, max_total_cl - total_cl);
	}
}

static ocf_pf_claim_t ocf_prefetch_claim_type(struct ocf_request *req,
		uint16_t status)
{
	if (req->rw != OCF_READ)
		return ocf_pf_claim_write;

	if (req->cache_mode == ocf_req_cache_mode_pt)
		return ocf_pf_claim_pass_through;

	if (status != LOOKUP_HIT)
		return ocf_pf_claim_unfilled;

	if (!ocf_engine_is_hit(req))
		return ocf_pf_claim_partial_miss;

	return ocf_pf_claim_cache_read;
}

void ocf_prefetch_account_claim(struct ocf_request *req,
		ocf_part_id_t part_id, uint32_t line, uint16_t status)
{
	uint64_t served = BLOCKS_TO_BYTES(
			ocf_map_line_end_block(req, line) -
			ocf_map_line_start_block(req, line) + 1);

	ocf_core_stats_prefetch_claim_update(req->core, part_id,
			ocf_prefetch_claim_type(req, status),
			ocf_line_size(req->cache), served);
}

void ocf_prefetch_account_victim(ocf_cache_t cache, ocf_core_t core,
		ocf_part_id_t src_part_id, ocf_part_id_t dst_part_id)
{
	if (ocf_part_is_prefetch(src_part_id)) {
		ocf_core_stats_prefetch_evicted_update(core, src_part_id,
				ocf_line_size(cache));
	} else if (ocf_part_is_prefetch(dst_part_id)) {
		ocf_core_stats_prefetch_displaced_update(core, dst_part_id,
				ocf_line_size(cache));
	}
}

void ocf_prefetch_setup(ocf_cache_t cache)
{
	ocf_pf_id_t pf_id;

	for_each_pf(pf_id) {
		if (ocf_pf_ops[pf_id].setup)
			ocf_pf_ops[pf_id].setup(cache);
	}
}

int ocf_prefetch_set_param(ocf_cache_t cache, ocf_pf_id_t pf_id,
		uint32_t param_id, uint32_t param_value)
{
	ENV_BUG_ON(!OCF_PF_ID_VALID(pf_id));

	if (!ocf_pf_ops[pf_id].set_param)
		return -OCF_ERR_INVAL;

	return ocf_pf_ops[pf_id].set_param(cache, param_id, param_value);
}

int ocf_prefetch_get_param(ocf_cache_t cache, ocf_pf_id_t pf_id,
		uint32_t param_id, uint32_t *param_value)
{
	ENV_BUG_ON(!OCF_PF_ID_VALID(pf_id));

	if (!ocf_pf_ops[pf_id].get_param)
		return -OCF_ERR_INVAL;

	return ocf_pf_ops[pf_id].get_param(cache, param_id, param_value);
}

void ocf_prefetch_init(ocf_cache_t cache, ocf_core_t core)
{
	ocf_pf_mask_t pf_mask = cache->conf_meta->prefetch_mask;
	ocf_pf_id_t pf_id;

	for_each_pf_mask(pf_id, pf_mask) {
		if (ocf_pf_ops[pf_id].init)
			ocf_pf_ops[pf_id].init(core);
	}
}

void ocf_prefetch_init_one(ocf_core_t core, ocf_pf_id_t pf_id)
{
	if (ocf_pf_ops[pf_id].init)
		ocf_pf_ops[pf_id].init(core);
}

void ocf_prefetch_deinit_one(ocf_core_t core, ocf_pf_id_t pf_id)
{
	if (ocf_pf_ops[pf_id].deinit)
		ocf_pf_ops[pf_id].deinit(core);
}

void ocf_prefetch_deinit(ocf_cache_t cache, ocf_core_t core)
{
	ocf_pf_mask_t pf_mask = cache->conf_meta->prefetch_mask;
	ocf_pf_id_t pf_id;

	for_each_pf_mask(pf_id, pf_mask) {
		if (ocf_pf_ops[pf_id].deinit)
			ocf_pf_ops[pf_id].deinit(core);
	}
}

void ocf_prefetch(struct ocf_request *req)
{
	ocf_pf_mask_t pf_mask = req->cache->conf_meta->prefetch_mask;
	struct ocf_pf_range ranges[ocf_pf_num] = {};
	ocf_pf_id_t pf_id;

	if (req->rw != OCF_READ)
		return;

	switch (req->cache_mode) {
	case ocf_req_cache_mode_pt:
	case ocf_req_cache_mode_wo:
		return;
	default:
		break;
	}

	for_each_pf_mask(pf_id, pf_mask)
		ocf_pf_ops[pf_id].get_range(req, &ranges[pf_id]);

	for_each_pf_mask(pf_id, pf_mask)
		ocf_prefetch_range(req, pf_id, &ranges[pf_id]);
}
