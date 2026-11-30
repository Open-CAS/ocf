/*
 * Copyright(c) 2012-2022 Intel Corporation
 * Copyright(c) 2024 Huawei Technologies
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __ENGINE_COMMON_H__
#define __ENGINE_COMMON_H__

#include "../ocf_cache_priv.h"
#include "../ocf_request.h"
#include "../utils/utils_cache_line.h"

/**
 * @file engine_common.h
 * @brief OCF cache engine common module
 */

/**
 * @brief Signal and handle OCF request error
 *
 * @param req OCF request
 * @param stop_cache Indicates if OCF cache engine need to be stopped
 * @param msg Error message to be printed into log
 */
void ocf_engine_error(struct ocf_request *req, bool stop_cache,
		const char *msg);

/**
 * @brief Check if OCF request is hit
 *
 * @param req OCF request
 *
 * @retval true HIT
 * @retval false MISS
 */
static inline bool ocf_engine_is_hit(struct ocf_request *req)
{
	return req->info.hit_no == req->core_line_count;
}

/**
 * @brief Check if OCF request is miss
 *
 * @param req OCF request
 *
 * @retval true MISS
 * @retval false HIT
 */
#define ocf_engine_is_miss(req) (!ocf_engine_is_hit(req))

/**
 * @brief Check if all the cache lines are assigned to a good partition
 *
 * @param req OCF request
 *
 * @retval true request's cache lines are assigned to a good partition
 * @retval false some of the request's cache lines needs to be reassigned to
 * a target partition
 */
static inline bool ocf_engine_needs_repart(struct ocf_request *req)
{
	return req->info.re_part_no > 0;
}

/**
 * @brief Check if all cache lines are mapped fully
 *
 * @param req OCF request
 *
 * @retval true request is mapped fully
 * @retval false request is not mapped fully and remap might be run in
 * order to complete mapping
 */
static inline bool ocf_engine_is_mapped(struct ocf_request *req)
{
	return req->info.hit_no + req->info.invalid_no == req->core_line_count;
}

/**
 * @brief Check if all cache lines are dirty
 *
 * @param req OCF request
 *
 * @retval true request is dirty fully
 * @retval false request is not dirty fully
 */
static inline bool ocf_engine_is_dirty_all(struct ocf_request *req)
{
	return req->info.dirty_all == req->core_line_count;
}

/*
 * Dirty cache lines of all cores, counted at most once per millisecond
 */
uint32_t ocf_engine_get_dirty_lines_approx(ocf_cache_t cache);

/**
 * @brief Check if request reached dirty lines limit
 *
 * @param req OCF request after lookup
 *
 * @retval true request must be written through
 * @retval false request may be written back
 */
static inline bool ocf_engine_dirty_limit_reached(struct ocf_request *req)
{
	uint32_t max_lines = req->cache->conf_meta->max_dirty_lines;
	uint32_t new_lines;
	uint64_t dirty_lines;

	if (req->cache->conf_meta->dirty_limit_policy !=
			ocf_dirty_limit_policy_always) {
		return false;
	}

	/* Cache lines without any dirty sector become dirty */
	new_lines = req->core_line_count - req->info.dirty_any;

	/* Fully dirty request does not insert any new dirty data */
	if (!new_lines)
		return false;

	dirty_lines = ocf_engine_get_dirty_lines_approx(req->cache);

	return dirty_lines + new_lines > max_lines;
}

/**
 * @brief Get number of mapped cache lines
 *
 * @param req OCF request
 *
 * @return Number of mapped cache lines
 */
static inline uint32_t ocf_engine_mapped_count(struct ocf_request *req)
{
	return req->info.hit_no + req->info.invalid_no;
}

/**
 * @brief Get number of unmapped cache lines
 *
 * @param req OCF request
 *
 * @return Number of unmapped cache lines
 */
static inline uint32_t ocf_engine_unmapped_count(struct ocf_request *req)
{
	return req->core_line_count -
		(req->info.hit_no + req->info.invalid_no + req->info.insert_no);
}

void ocf_map_cache_line(struct ocf_request *req,
		unsigned int idx, ocf_cache_line_t cache_line);

/**
 * @brief Get number of cache lines to repart
 *
 * @param req OCF request
 *
 * @retval Number of cache lines to repart
 */
static inline uint32_t ocf_engine_repart_count(struct ocf_request *req)
{
	return req->info.re_part_no;
}

static inline uint32_t ocf_engine_is_sequential(struct ocf_request *req)
{
	return req->info.hit_no + req->info.insert_no == req->core_line_count
			&& req->info.seq_no == req->core_line_count - 1;
}

/**
 * @brief Get number of IOs to perform cache read or write
 *
 * @param req OCF request
 *
 * @return Count of cache IOs
 */
static inline uint32_t ocf_engine_io_count(struct ocf_request *req)
{
	return ocf_engine_is_sequential(req) ? 1 : req->core_line_count;
}

static inline
bool ocf_engine_map_all_sec_dirty(struct ocf_request *req, uint32_t line)
{
	uint8_t start = ocf_map_line_start_block(req, line);
	uint8_t end = ocf_map_line_end_block(req, line);

	if (req->map[line].status != LOOKUP_HIT)
		return false;

	return metadata_test_dirty_all_sec(req->cache, req->map[line].coll_idx,
		start, end);
}

static inline
bool ocf_engine_map_all_sec_clean(struct ocf_request *req, uint32_t line)
{
	uint8_t start = ocf_map_line_start_block(req, line);
	uint8_t end = ocf_map_line_end_block(req, line);

	if (req->map[line].status != LOOKUP_HIT)
		return false;

	if (!metadata_test_valid_sec(req->cache, req->map[line].coll_idx,
			start, end)) {
		return false;
	}

	return !metadata_test_dirty_sec(req->cache, req->map[line].coll_idx,
			start, end);
}

static inline
bool ocf_engine_map_all_sec_valid(struct ocf_request *req, uint32_t line)
{
	uint8_t start = ocf_map_line_start_block(req, line);
	uint8_t end = ocf_map_line_end_block(req, line);

	if (req->map[line].status != LOOKUP_HIT)
		return false;

	return metadata_test_valid_sec(req->cache, req->map[line].coll_idx,
			start, end);
}

/**
 * @brief Clean request (flush dirty data to the core device)
 *
 * @param req OCF request
 *
 * @note After successful cleaning:
 *	- Dirty status bits in request info will be cleared
 *	- Request will be pushed front, <B>IO interface need to be set</B>
 *
 * @note In case of failure:
 *	- unlock request
 *	- complete request to the application
 *	- free request
 */
void ocf_engine_clean(struct ocf_request *req);

void ocf_engine_lookup_map_entry(struct ocf_cache *cache,
		struct ocf_map_info *entry, ocf_core_id_t core_id,
		uint64_t core_line);

/**
 * @brief Engine-specific callbacks for common request handling rountine
 *
 * TODO(arutk): expand this structure to fit all engines and all steps
 */
struct ocf_engine_callbacks
{
	/** Resume handling after acquiring asynchronous lock */
	ocf_req_async_lock_cb resume;
};

/**
 * @brief Prepare cache lines for miss request
 *
 * @param req OCF request
 */
void ocf_prepare_clines_miss(struct ocf_request *req);

/**
 * @brief Map and lock cachelines
 *
 * @param req OCF request
 *
 * @returns cacheline lock status
 * @retval OCF_LOCK_ACQUIRED in case of success and CLs locked
 * @retval OCF_LOCK_NOT_ACQUIRED in case of success and waiting for CL lock
 * @retval <0 other error code
 */
int ocf_engine_prepare_clines(struct ocf_request *req);

/**
* @brief Check if the OCF request is mapped to cache (lookup cache)
*
* @note This function checks if there is a HIT without updating hotness info
*
* @param req OCF request
*/
void ocf_engine_lookup(struct ocf_request *req);

/**
 * @brief Traverse OCF request (lookup cache)
 *
 * @note This function does not evict cachelines. Only lookup in metadata is
 * performed. Main purpose of this function is to check if there is a HIT.
 *
 * @param req OCF request
 */
void ocf_engine_traverse(struct ocf_request *req);

/**
 * @brief Check if OCF request mapping is still valid
 *
 * @note If mapping entries is invalid it will be marked
 *
 * @param req OCF request
 *
 * @retval 0 - OCF request mapping is valid
 * @return Non zero - OCF request mapping is invalid and need to call re-mapping
 */
int ocf_engine_check(struct ocf_request *req);

/**
 * @brief Update OCF request info after evicting a cacheline
 *
 * @param cache OCF cache instance
 * @param req OCF request
 * @param idx cacheline index within the request
 */
void ocf_engine_patch_req_info(struct ocf_cache *cache,
		struct ocf_request *req, uint32_t idx);

/**
 * @brief Update OCF request block statistics for an exported object
 *
 * @param req OCF request
 */
void ocf_engine_update_block_stats(struct ocf_request *req);

/**
 * @brief Update OCF request request statistics for an exported object
 * (not applicable to write wi and to read wt
 *
 * @param req OCF request
 */
void ocf_engine_update_request_stats(struct ocf_request *req);

void inc_fallback_pt_error_counter(ocf_cache_t cache);

void ocf_engine_on_resume(struct ocf_request *req);

void ocf_engine_set_hot(struct ocf_request *req);

#endif /* __ENGINE_COMMON_H__ */
