/*
 * Copyright(c) 2012-2022 Intel Corporation
 * Copyright(c) 2023 Huawei Technologies
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf/ocf.h"
#include "ocf_priv.h"
#include "ocf_cache_priv.h"
#include "ocf_env.h"
#include "metadata/metadata.h"
#include "engine/cache_engine.h"
#include "prefetch/ocf_prefetch_priv.h"
#include "utils/utils_user_part.h"
#include "utils/utils_cache_line.h"
#include "utils/utils_stats.h"

static void _fill_req(struct ocf_stats_requests *req, struct ocf_stats_core *s)
{
	uint64_t serviced = s->read_reqs.total + s->write_reqs.total;
	uint64_t total = serviced + s->read_reqs.pass_through +
			s->write_reqs.pass_through;
	uint64_t hit;
	uint64_t prefetch_total = 0;
	uint64_t cleaner_total;
	uint64_t internal_total;
	ocf_pf_id_t pf_id;

	/* Reads Section */
	hit = s->read_reqs.total - (s->read_reqs.full_miss +
			s->read_reqs.partial_miss + s->read_reqs.deferred);
	_set(&req->rd_hits, hit, total);
	_set(&req->rd_deferred, s->read_reqs.deferred, total);
	_set(&req->rd_partial_misses, s->read_reqs.partial_miss, total);
	_set(&req->rd_full_misses, s->read_reqs.full_miss, total);
	_set(&req->rd_total, s->read_reqs.total, total);

	/* Write Section */
	hit = s->write_reqs.total - (s->write_reqs.full_miss +
			s->write_reqs.partial_miss + s->write_reqs.deferred);
	_set(&req->wr_hits, hit, total);
	_set(&req->wr_deferred, s->write_reqs.deferred, total);
	_set(&req->wr_partial_misses, s->write_reqs.partial_miss, total);
	_set(&req->wr_full_misses, s->write_reqs.full_miss, total);
	_set(&req->wr_total, s->write_reqs.total, total);

	/* Pass-Through section */
	_set(&req->rd_pt, s->read_reqs.pass_through, total);
	_set(&req->wr_pt, s->write_reqs.pass_through, total);
	_set(&req->serviced, serviced, total);

	/* Prefetch Section */
	for_each_pf(pf_id)
		prefetch_total += s->prefetch_reqs[pf_id].total;
	for_each_pf(pf_id) {
		_set(&req->prefetch[pf_id], s->prefetch_reqs[pf_id].total,
				prefetch_total);
	}

	/* Cleaner Section */
	cleaner_total = s->cleaner_reqs.total;
	_set(&req->cleaner, cleaner_total, cleaner_total);

	/* Summary */
	internal_total = prefetch_total + cleaner_total;
	_set(&req->user, total, total);
	_set(&req->total, total + internal_total, total + internal_total);
}

static void _fill_req_part(struct ocf_stats_requests *req,
		struct ocf_stats_io_class *s)
{
	uint64_t serviced = s->read_reqs.total + s->write_reqs.total;
	uint64_t total = serviced + s->read_reqs.pass_through +
			s->write_reqs.pass_through;
	uint64_t hit;
	uint64_t prefetch_total = 0;
	uint64_t cleaner_total;
	uint64_t internal_total;
	ocf_pf_id_t pf_id;

	/* Reads Section */
	hit = s->read_reqs.total - (s->read_reqs.full_miss +
			s->read_reqs.partial_miss + s->read_reqs.deferred);
	_set(&req->rd_hits, hit, total);
	_set(&req->rd_deferred, s->read_reqs.deferred, total);
	_set(&req->rd_partial_misses, s->read_reqs.partial_miss, total);
	_set(&req->rd_full_misses, s->read_reqs.full_miss, total);
	_set(&req->rd_total, s->read_reqs.total, total);

	/* Write Section */
	hit = s->write_reqs.total - (s->write_reqs.full_miss +
			s->write_reqs.partial_miss + s->write_reqs.deferred);
	_set(&req->wr_hits, hit, total);
	_set(&req->wr_deferred, s->write_reqs.deferred, total);
	_set(&req->wr_partial_misses, s->write_reqs.partial_miss, total);
	_set(&req->wr_full_misses, s->write_reqs.full_miss, total);
	_set(&req->wr_total, s->write_reqs.total, total);

	/* Pass-Through section */
	_set(&req->rd_pt, s->read_reqs.pass_through, total);
	_set(&req->wr_pt, s->write_reqs.pass_through, total);
	_set(&req->serviced, serviced, total);

	/* Prefetch Section */
	for_each_pf(pf_id)
		prefetch_total += s->prefetch_reqs[pf_id].total;
	for_each_pf(pf_id) {
		_set(&req->prefetch[pf_id], s->prefetch_reqs[pf_id].total,
				prefetch_total);
	}

	/* Cleaner Section */
	cleaner_total = s->cleaner_reqs.total;
	_set(&req->cleaner, cleaner_total, cleaner_total);

	/* Summary */
	internal_total = prefetch_total + cleaner_total;
	_set(&req->user, total, total);
	_set(&req->total, total + internal_total, total + internal_total);
}

static void _fill_blocks(struct ocf_stats_blocks *blocks,
		const struct ocf_stats_core *s)
{
	uint64_t rd, wr, total, core_total, cache_total;
	uint64_t pf_rd = 0, pf_wr = 0, cl_rd, cl_wr;
	ocf_pf_id_t pf_id;

	for_each_pf(pf_id) {
		pf_rd += _bytes4k(s->prefetch_blocks[pf_id].read);
		pf_wr += _bytes4k(s->prefetch_blocks[pf_id].write);
	}
	cl_rd = _bytes4k(s->cleaner_blocks.read);
	cl_wr = _bytes4k(s->cleaner_blocks.write);

	/* Core volume */
	rd = _bytes4k(s->core_volume.read);
	wr = _bytes4k(s->core_volume.write);
	core_total = rd + wr + pf_rd + cl_wr;

	_set(&blocks->core_volume_rd, rd, core_total);
	_set(&blocks->core_volume_wr, wr, core_total);
	_set(&blocks->core_volume_total, core_total, core_total);

	/* Cache volume */
	rd = _bytes4k(s->cache_volume.read);
	wr = _bytes4k(s->cache_volume.write);
	cache_total = rd + wr + pf_wr + cl_rd;

	_set(&blocks->cache_volume_rd, rd, cache_total);
	_set(&blocks->cache_volume_wr, wr, cache_total);
	_set(&blocks->cache_volume_total, cache_total, cache_total);

	/* Core (cache volume) */
	rd = _bytes4k(s->core.read);
	wr = _bytes4k(s->core.write);
	total = rd + wr;

	_set(&blocks->volume_rd, rd, total);
	_set(&blocks->volume_wr, wr, total);
	_set(&blocks->volume_total, total, total);

	/* Pass Through */
	rd = _bytes4k(s->pass_through_blocks.read);
	wr = _bytes4k(s->pass_through_blocks.write);
	total = rd + wr;

	_set(&blocks->pass_through_rd, rd, total);
	_set(&blocks->pass_through_wr, wr, total);
	_set(&blocks->pass_through_total, total, total);

	/* Prefetch */
	_set(&blocks->prefetch_core_rd, pf_rd, core_total);
	_set(&blocks->prefetch_cache_wr, pf_wr, cache_total);

	/* Cleaner */
	_set(&blocks->cleaner_cache_rd, cl_rd, cache_total);
	_set(&blocks->cleaner_core_wr, cl_wr, core_total);
}

static void _fill_blocks_part(struct ocf_stats_blocks *blocks,
		const struct ocf_stats_io_class *s)
{
	uint64_t rd, wr, total, core_total, cache_total;
	uint64_t pf_rd = 0, pf_wr = 0, cl_rd, cl_wr;
	ocf_pf_id_t pf_id;

	for_each_pf(pf_id) {
		pf_rd += _bytes4k(s->prefetch_blocks[pf_id].read);
		pf_wr += _bytes4k(s->prefetch_blocks[pf_id].write);
	}
	cl_rd = _bytes4k(s->cleaner_blocks.read);
	cl_wr = _bytes4k(s->cleaner_blocks.write);

	/* Core volume */
	rd = _bytes4k(s->core_blocks.read);
	wr = _bytes4k(s->core_blocks.write);
	core_total = rd + wr + pf_rd + cl_wr;

	_set(&blocks->core_volume_rd, rd, core_total);
	_set(&blocks->core_volume_wr, wr, core_total);
	_set(&blocks->core_volume_total, core_total, core_total);

	/* Cache volume */
	rd = _bytes4k(s->cache_blocks.read);
	wr = _bytes4k(s->cache_blocks.write);
	cache_total = rd + wr + pf_wr + cl_rd;

	_set(&blocks->cache_volume_rd, rd, cache_total);
	_set(&blocks->cache_volume_wr, wr, cache_total);
	_set(&blocks->cache_volume_total, cache_total, cache_total);

	/* Core (cache volume) */
	rd = _bytes4k(s->blocks.read);
	wr = _bytes4k(s->blocks.write);
	total = rd + wr;

	_set(&blocks->volume_rd, rd, total);
	_set(&blocks->volume_wr, wr, total);
	_set(&blocks->volume_total, total, total);

	/* Pass Through */
	rd = _bytes4k(s->pass_through_blocks.read);
	wr = _bytes4k(s->pass_through_blocks.write);
	total = rd + wr;

	_set(&blocks->pass_through_rd, rd, total);
	_set(&blocks->pass_through_wr, wr, total);
	_set(&blocks->pass_through_total, total, total);

	/* Prefetch */
	_set(&blocks->prefetch_core_rd, pf_rd, core_total);
	_set(&blocks->prefetch_cache_wr, pf_wr, cache_total);

	/* Cleaner */
	_set(&blocks->cleaner_cache_rd, cl_rd, cache_total);
	_set(&blocks->cleaner_core_wr, cl_wr, core_total);
}

static void __fill_prefetch_policy(struct ocf_stats_prefetch_policy *p,
		uint64_t pf_rd, uint64_t pf_wr, const uint64_t *claimed,
		const uint64_t *served, uint64_t evicted, uint64_t displaced,
		uint64_t demand_rd, uint64_t total_rd, uint64_t total_wr)
{
	uint64_t used, predicted, accounted, outstanding;
	uint64_t claimed_total = 0;
	ocf_pf_claim_t pf_claim;

	_set(&p->core_rd, pf_rd, total_rd);
	_set(&p->cache_wr, pf_wr, total_wr);

	for_each_pf_claim(pf_claim) {
		claimed_total += claimed[pf_claim];
		_set(&p->claimed[pf_claim], claimed[pf_claim], pf_wr);
	}

	_set(&p->evicted, evicted, pf_wr);

	accounted = claimed_total + evicted;
	outstanding = pf_wr > accounted ? pf_wr - accounted : 0;
	_set(&p->outstanding, outstanding, pf_wr);

	_set(&p->displaced, displaced, pf_wr);

	used = served[ocf_pf_claim_cache_read];
	predicted = used + served[ocf_pf_claim_pass_through] +
			served[ocf_pf_claim_partial_miss];
	_set(&p->used_coverage, used, used + demand_rd);
	_set(&p->predicted_coverage, predicted, used + demand_rd);

	_set(&p->amplification, pf_rd, demand_rd);
}

static void __fill_prefetch(struct ocf_stats_prefetch *prefetch,
		const struct ocf_stats_block *pf_blocks,
		const uint64_t (*pf_claimed)[ocf_pf_claim_num],
		const uint64_t (*pf_served)[ocf_pf_claim_num],
		const uint64_t *pf_evicted, const uint64_t *pf_displaced,
		uint64_t demand_rd, uint64_t demand_wr)
{
	uint64_t pf_rd_one[ocf_pf_num], pf_wr_one[ocf_pf_num];
	uint64_t pf_rd_all = 0, pf_wr_all = 0;
	uint64_t pf_evicted_one, pf_displaced_one;
	uint64_t pf_evicted_all = 0, pf_displaced_all = 0;
	uint64_t pf_claimed_one[ocf_pf_claim_num];
	uint64_t pf_served_one[ocf_pf_claim_num];
	uint64_t pf_claimed_all[ocf_pf_claim_num] = {};
	uint64_t pf_served_all[ocf_pf_claim_num] = {};
	uint64_t total_rd, total_wr;
	ocf_pf_id_t pf_id;
	ocf_pf_claim_t pf_claim;

	for_each_pf(pf_id) {
		pf_rd_one[pf_id] = _bytes4k(pf_blocks[pf_id].read);
		pf_rd_all += pf_rd_one[pf_id];
		pf_wr_one[pf_id] = _bytes4k(pf_blocks[pf_id].write);
		pf_wr_all += pf_wr_one[pf_id];
	}

	total_rd = pf_rd_all + demand_rd;
	total_wr = pf_wr_all + demand_wr;

	for_each_pf(pf_id) {
		for_each_pf_claim(pf_claim) {
			pf_claimed_one[pf_claim] = _bytes4k(pf_claimed[pf_id][pf_claim]);
			pf_claimed_all[pf_claim] += pf_claimed_one[pf_claim];
			pf_served_one[pf_claim] = _bytes4k(pf_served[pf_id][pf_claim]);
			pf_served_all[pf_claim] += pf_served_one[pf_claim];
		}

		pf_evicted_one = _bytes4k(pf_evicted[pf_id]);
		pf_evicted_all += pf_evicted_one;
		pf_displaced_one = _bytes4k(pf_displaced[pf_id]);
		pf_displaced_all += pf_displaced_one;

		__fill_prefetch_policy(&prefetch->policy[pf_id], pf_rd_one[pf_id],
				pf_wr_one[pf_id], pf_claimed_one, pf_served_one,
				pf_evicted_one, pf_displaced_one, demand_rd,
				total_rd, total_wr);
	}

	__fill_prefetch_policy(&prefetch->total, pf_rd_all, pf_wr_all, pf_claimed_all,
			pf_served_all, pf_evicted_all, pf_displaced_all, demand_rd,
			total_rd, total_wr);
}

static void _fill_prefetch(struct ocf_stats_prefetch *prefetch,
		const struct ocf_stats_core *s)
{
	__fill_prefetch(prefetch, s->prefetch_blocks, s->prefetch_claimed,
			s->prefetch_served, s->prefetch_evicted, s->prefetch_displaced,
			_bytes4k(s->core_volume.read), _bytes4k(s->cache_volume.write));
}

static void _fill_prefetch_part(struct ocf_stats_prefetch *prefetch,
		ocf_part_id_t part_id, const struct ocf_stats_io_class *s)
{
	uint64_t claimed[ocf_pf_num][ocf_pf_claim_num] = {};
	uint64_t served[ocf_pf_num][ocf_pf_claim_num] = {};
	uint64_t evicted[ocf_pf_num] = {};
	uint64_t displaced[ocf_pf_num] = {};
	ocf_pf_claim_t pf_claim;
	ocf_pf_id_t pf_id;

	if (ocf_part_is_prefetch(part_id)) {
		pf_id = ocf_pf_part_to_id(part_id);

		for_each_pf_claim(pf_claim) {
			claimed[pf_id][pf_claim] = s->prefetch_claimed[pf_claim];
			served[pf_id][pf_claim] = s->prefetch_served[pf_claim];
		}
		evicted[pf_id] = s->prefetch_evicted;
		displaced[pf_id] = s->prefetch_displaced;
	}

	__fill_prefetch(prefetch, s->prefetch_blocks, claimed, served, evicted, displaced,
			_bytes4k(s->core_blocks.read), _bytes4k(s->cache_blocks.write));
}

static void _fill_errors(struct ocf_stats_errors *errors,
		struct ocf_stats_core *s)
{
	uint64_t rd, wr, total;

	rd = s->core_errors.read;
	wr = s->core_errors.write;
	total = rd + wr;
	_set(&errors->core_volume_rd, rd, total);
	_set(&errors->core_volume_wr, wr, total);
	_set(&errors->core_volume_total, total, total);

	rd = s->cache_errors.read;
	wr = s->cache_errors.write;
	total = rd + wr;
	_set(&errors->cache_volume_rd, rd, total);
	_set(&errors->cache_volume_wr, wr, total);
	_set(&errors->cache_volume_total, total, total);

	total = s->core_errors.read + s->core_errors.write +
		s->cache_errors.read + s->cache_errors.write;

	_set(&errors->total, total, total);
}

static void _accumulate_block(struct ocf_stats_block *to,
		const struct ocf_stats_block *from)
{
	to->read += from->read;
	to->write += from->write;
}

static void _accumulate_reqs(struct ocf_stats_req *to,
		const struct ocf_stats_req *from)
{
	to->full_miss += from->full_miss;
	to->deferred += from->deferred;
	to->partial_miss += from->partial_miss;
	to->total += from->total;
	to->pass_through += from->pass_through;
}

static void _accumulate_errors(struct ocf_stats_error *to,
		const struct ocf_stats_error *from)
{
	to->read += from->read;
	to->write += from->write;
}

static int _accumulate_io_class_stats(ocf_core_t core, ocf_part_id_t part_id,
		struct ocf_stats_io_class *total)
{
	int result;
	struct ocf_stats_io_class stats;
	ocf_pf_id_t pf_id;
	ocf_pf_claim_t pf_claim;

	result = ocf_core_io_class_get_stats(core, part_id, &stats);
	if (result)
		return result;

	total->occupancy_clines += stats.occupancy_clines;
	total->dirty_clines += stats.dirty_clines;
	total->free_clines = stats.free_clines;

	_accumulate_block(&total->cache_blocks, &stats.cache_blocks);
	_accumulate_block(&total->core_blocks, &stats.core_blocks);
	_accumulate_block(&total->blocks, &stats.blocks);
	_accumulate_block(&total->pass_through_blocks, &stats.pass_through_blocks);

	_accumulate_reqs(&total->read_reqs, &stats.read_reqs);
	_accumulate_reqs(&total->write_reqs, &stats.write_reqs);

	/* Prefetch section */
	for_each_pf(pf_id) {
		_accumulate_reqs(&total->prefetch_reqs[pf_id],
				&stats.prefetch_reqs[pf_id]);
		_accumulate_block(&total->prefetch_blocks[pf_id],
				&stats.prefetch_blocks[pf_id]);
	}
	for_each_pf_claim(pf_claim) {
		total->prefetch_claimed[pf_claim] += stats.prefetch_claimed[pf_claim];
		total->prefetch_served[pf_claim] += stats.prefetch_served[pf_claim];
	}
	total->prefetch_evicted += stats.prefetch_evicted;
	total->prefetch_displaced += stats.prefetch_displaced;

	/* Cleaner section */
	_accumulate_reqs(&total->cleaner_reqs, &stats.cleaner_reqs);
	_accumulate_block(&total->cleaner_blocks, &stats.cleaner_blocks);

	return 0;
}

static void _ocf_stats_part_fill(ocf_cache_t cache, ocf_part_id_t part_id,
		struct ocf_stats_io_class *stats , struct ocf_stats_usage *usage,
		struct ocf_stats_requests *req, struct ocf_stats_blocks *blocks,
		struct ocf_stats_prefetch *prefetch)
{
	uint64_t cache_size, cache_line_size;

	cache_line_size = ocf_cache_get_line_size(cache);
	cache_size = ocf_cache_get_line_count(cache);

	if (usage) {
		_set(&usage->occupancy,
			_lines4k(stats->occupancy_clines, cache_line_size),
			_lines4k(cache_size, cache_line_size));

		_set(&usage->free,
			_lines4k(stats->free_clines, cache_line_size),
			_lines4k(cache_size, cache_line_size));

		_set(&usage->clean,
			_lines4k(stats->occupancy_clines - stats->dirty_clines,
				cache_line_size),
			_lines4k(stats->occupancy_clines, cache_line_size));

		_set(&usage->dirty,
			_lines4k(stats->dirty_clines, cache_line_size),
			_lines4k(stats->occupancy_clines, cache_line_size));
	}

	if (req)
		_fill_req_part(req, stats);

	if (blocks)
		_fill_blocks_part(blocks, stats);

	if (prefetch)
		_fill_prefetch_part(prefetch, part_id, stats);
}

int ocf_stats_collect_part_core(ocf_core_t core, ocf_part_id_t part_id,
		struct ocf_stats_usage *usage, struct ocf_stats_requests *req,
		struct ocf_stats_blocks *blocks,
		struct ocf_stats_prefetch *prefetch)
{
	struct ocf_stats_io_class s;
	ocf_cache_t cache;
	int result = 0;

	OCF_CHECK_NULL(core);

	cache = ocf_core_get_cache(core);

	if (ocf_cache_is_standby(cache))
		return -OCF_ERR_CACHE_STANDBY;

	if (part_id > OCF_IO_CLASS_ID_MAX)
		return -OCF_ERR_INVAL;

	_ocf_stats_zero(usage);
	_ocf_stats_zero(req);
	_ocf_stats_zero(blocks);
	_ocf_stats_zero(prefetch);

	result = ocf_core_io_class_get_stats(core, part_id, &s);
	if (result)
		return result;

	_ocf_stats_part_fill(cache, part_id, &s, usage, req, blocks, prefetch);

	return result;
}

int ocf_stats_collect_part_cache(ocf_cache_t cache, ocf_part_id_t part_id,
		struct ocf_stats_usage *usage, struct ocf_stats_requests *req,
		struct ocf_stats_blocks *blocks,
		struct ocf_stats_prefetch *prefetch)
{
	struct ocf_stats_io_class s = {};
	ocf_core_t core;
	ocf_core_id_t core_id;
	int result = 0;

	OCF_CHECK_NULL(cache);

	if (ocf_cache_is_standby(cache))
		return -OCF_ERR_CACHE_STANDBY;

	if (part_id > OCF_IO_CLASS_ID_MAX)
		return -OCF_ERR_INVAL;

	_ocf_stats_zero(usage);
	_ocf_stats_zero(req);
	_ocf_stats_zero(blocks);
	_ocf_stats_zero(prefetch);

	for_each_core(cache, core, core_id) {
		if (!core->opened)
			continue;
		result = _accumulate_io_class_stats(core, part_id, &s);
		if (result)
			return result;
	}

	_ocf_stats_part_fill(cache, part_id, &s, usage, req, blocks, prefetch);

	return result;
}

int ocf_stats_collect_core(ocf_core_t core,
		struct ocf_stats_usage *usage,
		struct ocf_stats_requests *req,
		struct ocf_stats_blocks *blocks,
		struct ocf_stats_prefetch *prefetch,
		struct ocf_stats_errors *errors)
{
	ocf_cache_t cache;
	uint64_t cache_occupancy, cache_size, cache_line_size;
	struct ocf_stats_core *s;
	int result;

	OCF_CHECK_NULL(core);

	s = env_vmalloc(sizeof(*s));
	if (!s)
		return -OCF_ERR_NO_MEM;

	cache = ocf_core_get_cache(core);

	if (ocf_cache_is_standby(cache)) {
		result = -OCF_ERR_CACHE_STANDBY;
		goto mem_free;
	}

	result = ocf_core_get_stats(core, s);
	if (result)
		goto mem_free;

	cache_line_size = ocf_cache_get_line_size(cache);
	cache_size = ocf_cache_get_line_count(cache);
	cache_occupancy = ocf_get_cache_occupancy(cache);

	_ocf_stats_zero(usage);
	_ocf_stats_zero(req);
	_ocf_stats_zero(blocks);
	_ocf_stats_zero(prefetch);
	_ocf_stats_zero(errors);

	if (usage) {
		_set(&usage->occupancy,
			_lines4k(s->cache_occupancy, cache_line_size),
			_lines4k(cache_size, cache_line_size));

		_set(&usage->free,
			_lines4k(cache_size - cache_occupancy, cache_line_size),
			_lines4k(cache_size, cache_line_size));

		_set(&usage->clean,
			_lines4k(s->cache_occupancy - s->dirty, cache_line_size),
			_lines4k(s->cache_occupancy, cache_line_size));

		_set(&usage->dirty,
			_lines4k(s->dirty, cache_line_size),
			_lines4k(s->cache_occupancy, cache_line_size));
	}

	if (req)
		_fill_req(req, s);

	if (blocks)
		_fill_blocks(blocks, s);

	if (prefetch)
		_fill_prefetch(prefetch, s);

	if (errors)
		_fill_errors(errors, s);

mem_free:
	env_vfree(s);
	return result;
}

static int _accumulate_stats(ocf_core_t core, struct ocf_stats_core *total)
{
	struct ocf_stats_core stats;
	int result;
	ocf_pf_id_t pf_id;
	ocf_pf_claim_t pf_claim;

	result = ocf_core_get_stats(core, &stats);
	if (result)
		return result;

	_accumulate_block(&total->cache_volume, &stats.cache_volume);
	_accumulate_block(&total->core_volume, &stats.core_volume);
	_accumulate_block(&total->core, &stats.core);
	_accumulate_block(&total->pass_through_blocks, &stats.pass_through_blocks);

	_accumulate_reqs(&total->read_reqs, &stats.read_reqs);
	_accumulate_reqs(&total->write_reqs, &stats.write_reqs);

	_accumulate_errors(&total->cache_errors, &stats.cache_errors);
	_accumulate_errors(&total->core_errors, &stats.core_errors);

	for_each_pf(pf_id) {
		_accumulate_reqs(&total->prefetch_reqs[pf_id],
				&stats.prefetch_reqs[pf_id]);
		_accumulate_block(&total->prefetch_blocks[pf_id],
				&stats.prefetch_blocks[pf_id]);

		for_each_pf_claim(pf_claim) {
			total->prefetch_claimed[pf_id][pf_claim] +=
					stats.prefetch_claimed[pf_id][pf_claim];
			total->prefetch_served[pf_id][pf_claim] +=
					stats.prefetch_served[pf_id][pf_claim];
		}
		total->prefetch_evicted[pf_id] += stats.prefetch_evicted[pf_id];
		total->prefetch_displaced[pf_id] += stats.prefetch_displaced[pf_id];
	}

	_accumulate_reqs(&total->cleaner_reqs, &stats.cleaner_reqs);
	_accumulate_block(&total->cleaner_blocks, &stats.cleaner_blocks);

	return 0;
}

int ocf_stats_collect_cache(ocf_cache_t cache,
		struct ocf_stats_usage *usage,
		struct ocf_stats_requests *req,
		struct ocf_stats_blocks *blocks,
		struct ocf_stats_prefetch *prefetch,
		struct ocf_stats_errors *errors)
{
	uint64_t cache_line_size;
	struct ocf_cache_info info;
	struct ocf_stats_core *s;
	ocf_core_t core;
	ocf_core_id_t core_id;
	int result;

	OCF_CHECK_NULL(cache);

	s = env_vzalloc(sizeof(*s));
	if (!s)
		return -OCF_ERR_NO_MEM;

	if (ocf_cache_is_standby(cache)) {
		result = -OCF_ERR_CACHE_STANDBY;
		goto mem_free;
	}

	result = ocf_cache_get_info(cache, &info);
	if (result)
		goto mem_free;

	cache_line_size = ocf_cache_get_line_size(cache);

	_ocf_stats_zero(usage);
	_ocf_stats_zero(req);
	_ocf_stats_zero(blocks);
	_ocf_stats_zero(prefetch);
	_ocf_stats_zero(errors);

	for_each_core(cache, core, core_id) {
		if (!core->opened)
			continue;
		result = _accumulate_stats(core, s);
		if (result)
			goto mem_free;
	}

	if (usage) {
		_set(&usage->occupancy,
			_lines4k(info.occupancy, cache_line_size),
			_lines4k(info.size, cache_line_size));

		_set(&usage->free,
			_lines4k(info.size - info.occupancy, cache_line_size),
			_lines4k(info.size, cache_line_size));

		_set(&usage->clean,
			_lines4k(info.occupancy - info.dirty, cache_line_size),
			_lines4k(info.size, cache_line_size));

		_set(&usage->dirty,
			_lines4k(info.dirty, cache_line_size),
			_lines4k(info.size, cache_line_size));
	}

	if (req)
		_fill_req(req, s);

	if (blocks)
		_fill_blocks(blocks, s);

	if (prefetch)
		_fill_prefetch(prefetch, s);

	if (errors)
		_fill_errors(errors, s);

mem_free:
	env_vfree(s);
	return result;
}
