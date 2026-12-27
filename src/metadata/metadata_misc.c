/*
 * Copyright(c) 2012-2021 Intel Corporation
 * Copyright(c) 2023 Huawei Technologies
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf/ocf.h"
#include "metadata.h"
#include "../utils/utils_cache_line.h"
#include "../concurrency/ocf_concurrency.h"
#include "../concurrency/ocf_metadata_concurrency.h"

/* the caller must hold the relevant cache block concurrency reader lock
 * and the metadata lock
 */
void ocf_metadata_remove_cache_line(struct ocf_cache *cache,
		ocf_cache_line_t cache_line)
{
	ocf_part_id_t partition_id =
			ocf_metadata_get_partition_id(cache, cache_line);

	ocf_metadata_remove_from_collision(cache, cache_line, partition_id);
}

void ocf_metadata_sparse_cache_line(struct ocf_cache *cache,
		ocf_cache_line_t cache_line)
{
	ocf_metadata_start_collision_shared_access(cache, cache_line);

	set_cache_line_invalid_no_flush(cache, 0, ocf_line_end_block(cache),
			cache_line);

	/*
	 * This is especially for removing inactive core
	 */
	metadata_clear_dirty(cache, cache_line);

	ocf_metadata_end_collision_shared_access(cache, cache_line);
}

/*
 * Locks the hash buckets one by one, not to stop the I/O of the cache for
 * the whole time, and goes through count of them from *bucket on, setting
 * it to the next one. Lines in use are skipped with -OCF_ERR_AGAIN.
 * Set core_id to OCF_CORE_ID_INVALID to clean the whole cache device.
 */
int ocf_metadata_sparse_range(struct ocf_cache *cache, int core_id,
			  uint64_t start_byte, uint64_t end_byte,
			  uint32_t *bucket, uint32_t count)
{
	struct ocf_alock *c = ocf_cache_line_concurrency(cache);
	uint64_t start_line = ocf_bytes_2_lines(cache, start_byte);
	uint64_t end_line = ocf_bytes_2_lines(cache, end_byte);
	uint32_t hash, num_hash = ocf_metadata_hash_entries(&cache->metadata);
	uint32_t end = OCF_MIN(num_hash, *bucket + count);
	ocf_cache_line_t terminator =
			ocf_metadata_terminator_line(&cache->metadata);
	ocf_cache_line_t line, next;
	ocf_core_id_t line_core_id;
	uint64_t core_line;
	unsigned lock_idx;
	uint32_t step = 0;
	bool match;
	int ret = 0;

	for (hash = *bucket; hash < end; hash++) {
		lock_idx = ocf_metadata_concurrency_next_idx(cache->mngt_queue);
		ocf_hb_id_prot_lock_wr(&cache->metadata_lock, lock_idx, hash);

		line = ocf_metadata_get_hash(cache, hash);
		while (line != terminator) {
			next = ocf_metadata_get_collision_next(cache, line);

			ocf_metadata_get_core_info(cache, line, &line_core_id,
					&core_line);
			if (core_id == OCF_CORE_ID_INVALID) {
				match = line_core_id != OCF_CORE_ID_INVALID;
			} else {
				match = line_core_id == core_id &&
					core_line >= start_line &&
					core_line <= end_line;
			}

			if (!match) {
				line = next;
				continue;
			}

			if (ocf_cache_line_try_lock_wr(c, line)) {
				if (metadata_test_dirty(cache, line))
					ocf_purge_cleaning_policy(cache, line);
				ocf_metadata_sparse_cache_line(cache, line);
				ocf_cache_line_unlock_wr(c, line);
			} else {
				ret = -OCF_ERR_AGAIN;
			}

			line = next;
		}

		ocf_hb_id_prot_unlock_wr(&cache->metadata_lock, lock_idx, hash);

		OCF_COND_RESCHED(step, 128);
	}

	*bucket = end;

	return ret;
}

int ocf_metadata_detach_cline_range(ocf_cache_t cache, ocf_cache_line_t begin,
		ocf_cache_line_t end)
{
	uint32_t step = 0;
	struct ocf_alock *c = ocf_cache_line_concurrency(cache);
	ocf_cache_line_t cline;

	if (begin > end)
		return -OCF_ERR_INVAL;

	if (end > ocf_metadata_line_count(&cache->metadata))
		return -OCF_ERR_INVAL;

	for (cline = begin; cline < end; ++cline) {
		ENV_BUG_ON(ocf_cache_line_is_used(c, cline));

		ocf_metadata_start_collision_shared_access(cache, cline);

		set_cache_line_unavailable(cache, 0, ocf_line_end_block(cache),
				cline);

		/*
		 * This is especially for removing inactive core
		 */
		metadata_clear_dirty(cache, cline);

		ocf_metadata_end_collision_shared_access(cache, cline);

		OCF_COND_RESCHED_DEFAULT(step);
	}

	return 0;
}

int ocf_metadata_restore_cline_range(ocf_cache_t cache, ocf_cache_line_t begin,
		ocf_cache_line_t end)
{
	uint32_t step = 0;
	ocf_cache_line_t cline;

	if (begin > end)
		return -OCF_ERR_INVAL;

	if (end > ocf_metadata_line_count(&cache->metadata))
		return -OCF_ERR_INVAL;

	for (cline = begin; cline < end; ++cline) {
		ocf_metadata_start_collision_shared_access(cache, cline);

		set_cache_line_available(cache, cline);

		ocf_metadata_end_collision_shared_access(cache, cline);

		OCF_COND_RESCHED_DEFAULT(step);
	}

	return 0;
}
