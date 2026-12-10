/*
 * Copyright(c) 2012-2022 Intel Corporation
 * Copyright(c) 2022-2023 Huawei Technologies
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf/ocf.h"
#include "metadata.h"
#include "metadata_internal.h"

static inline void ocf_metadata_list_info_set(
		struct ocf_metadata_list_info *info,
		ocf_cache_line_t next, ocf_cache_line_t prev)
{
	struct ocf_metadata_list_info t = { };

	t.next_col = next;
	t.prev_col = prev;
	info->entry = t.entry;
}

static inline void ocf_metadata_list_info_set_next(
		struct ocf_metadata_list_info *info,
		ocf_cache_line_t next)
{
	struct ocf_metadata_list_info t = { .entry = info->entry };

	t.next_col = next;
	info->entry = t.entry;
}

static inline void ocf_metadata_list_info_set_prev(
		struct ocf_metadata_list_info *info,
		ocf_cache_line_t prev)
{
	struct ocf_metadata_list_info t = { .entry = info->entry };

	t.prev_col = prev;
	info->entry = t.entry;
}

void ocf_metadata_set_collision_info(struct ocf_cache *cache,
		ocf_cache_line_t line, ocf_cache_line_t next,
		ocf_cache_line_t prev)
{
	struct ocf_metadata_list_info *info;
	struct ocf_metadata_ctrl *ctrl =
		(struct ocf_metadata_ctrl *) cache->metadata.priv;

	info = ocf_metadata_raw_wr_access(cache,
			&(ctrl->raw_desc[metadata_segment_list_info]), line);

	if (info)
		ocf_metadata_list_info_set(info, next, prev);
	else
		ocf_metadata_error(cache);
}

void ocf_metadata_set_collision_next(struct ocf_cache *cache,
		ocf_cache_line_t line, ocf_cache_line_t next)
{
	struct ocf_metadata_list_info *info;
	struct ocf_metadata_ctrl *ctrl =
		(struct ocf_metadata_ctrl *) cache->metadata.priv;

	info = ocf_metadata_raw_wr_access(cache,
			&(ctrl->raw_desc[metadata_segment_list_info]), line);

	if (info)
		ocf_metadata_list_info_set_next(info, next);
	else
		ocf_metadata_error(cache);
}

void ocf_metadata_set_collision_prev(struct ocf_cache *cache,
		ocf_cache_line_t line, ocf_cache_line_t prev)
{
	struct ocf_metadata_list_info *info;
	struct ocf_metadata_ctrl *ctrl =
		(struct ocf_metadata_ctrl *) cache->metadata.priv;

	info = ocf_metadata_raw_wr_access(cache,
			&(ctrl->raw_desc[metadata_segment_list_info]), line);

	if (info)
		ocf_metadata_list_info_set_prev(info, prev);
	else
		ocf_metadata_error(cache);
}

/*
 * Collision - Get
 */
struct ocf_metadata_map *ocf_metadata_get_collision(struct ocf_cache *cache,
		ocf_cache_line_t line)
{
	struct ocf_metadata_ctrl *ctrl
		= (struct ocf_metadata_ctrl *) cache->metadata.priv;

	return ocf_metadata_raw_wr_access(cache,
			&(ctrl->raw_desc[metadata_segment_collision]), line);
}

void ocf_metadata_get_core_info(struct ocf_cache *cache,
		ocf_cache_line_t line, ocf_core_id_t *core_id,
		uint64_t *core_line)
{
	const struct ocf_metadata_map *collision;

	collision = ocf_metadata_get_collision(cache, line);

	ENV_BUG_ON(!collision);

	if (core_id)
		*core_id = collision->core_id;
	if (core_line)
		*core_line = collision->core_line;
}

void ocf_metadata_set_core_info(struct ocf_cache *cache,
		ocf_cache_line_t line, ocf_core_id_t core_id,
		uint64_t core_line)
{
	struct ocf_metadata_map *collision;

	collision = ocf_metadata_get_collision(cache, line);

	if (collision) {
		collision->core_id = core_id;
		collision->core_line = core_line;
	} else {
		ocf_metadata_error(cache);
	}
}

ocf_core_id_t ocf_metadata_get_core_id(struct ocf_cache *cache,
		ocf_cache_line_t line)
{
	const struct ocf_metadata_map *collision;

	collision = ocf_metadata_get_collision(cache, line);

	if (collision)
		return collision->core_id;

	ocf_metadata_error(cache);
	return OCF_CORE_NUM;
}

bool ocf_metadata_test_checkpoint(struct ocf_cache *cache,
		ocf_cache_line_t line)
{
	const struct ocf_metadata_list_info *info;
	struct ocf_metadata_ctrl *ctrl =
		(struct ocf_metadata_ctrl *) cache->metadata.priv;
	struct ocf_metadata_list_info t;

	info = ocf_metadata_raw_rd_access(cache,
			&(ctrl->raw_desc[metadata_segment_list_info]), line);
	if (!info) {
		ocf_metadata_error(cache);
		return false;
	}

	t.entry = info->entry;
	return t.checkpoint;
}

void ocf_metadata_set_checkpoint(struct ocf_cache *cache,
		ocf_cache_line_t line, bool checkpoint)
{
	struct ocf_metadata_list_info *info;
	struct ocf_metadata_ctrl *ctrl =
		(struct ocf_metadata_ctrl *) cache->metadata.priv;
	struct ocf_metadata_list_info t;

	info = ocf_metadata_raw_wr_access(cache,
			&(ctrl->raw_desc[metadata_segment_list_info]), line);
	if (!info) {
		ocf_metadata_error(cache);
		return;
	}

	t.entry = info->entry;
	t.checkpoint = checkpoint;
	info->entry = t.entry;
}

void ocf_metadata_get_collision_info(struct ocf_cache *cache,
		ocf_cache_line_t line, ocf_cache_line_t *next,
		ocf_cache_line_t *prev)
{
	const struct ocf_metadata_list_info *info;
	struct ocf_metadata_ctrl *ctrl =
		(struct ocf_metadata_ctrl *) cache->metadata.priv;

	ENV_BUG_ON(NULL == next && NULL == prev);

	info = ocf_metadata_raw_rd_access(cache,
			&(ctrl->raw_desc[metadata_segment_list_info]), line);
	if (info) {
		/* Atomic read of the entry (aarch64/amd64) */
		struct ocf_metadata_list_info t = { .entry = info->entry };
		if (next)
			*next = t.next_col;
		if (prev)
			*prev = t.prev_col;
	} else {
		ocf_metadata_error(cache);

		if (next)
			*next = ocf_metadata_terminator_line(&cache->metadata);
		if (prev)
			*prev = ocf_metadata_terminator_line(&cache->metadata);
	}
}


/*
 *
 */
void ocf_metadata_add_to_collision(struct ocf_cache *cache,
		ocf_core_id_t core_id, uint64_t core_line,
		ocf_cache_line_t hash, ocf_cache_line_t cache_line)
{
	ocf_cache_line_t prev_cache_line = ocf_metadata_get_hash(cache, hash);
	ocf_cache_line_t line_entries =
			ocf_metadata_line_count(&cache->metadata);
	ocf_cache_line_t hash_entries =
			ocf_metadata_hash_entries(&cache->metadata);

	ENV_BUG_ON(!(hash < hash_entries));
	ENV_BUG_ON(!(cache_line < line_entries));

	/* Setup new node */
	ocf_metadata_set_core_info(cache, cache_line, core_id,
			core_line);

	/* Update collision info:
	 * - next is set to value from hash table;
	 * - previous is set to collision table entries value
	 */
	ocf_metadata_set_collision_info(cache, cache_line, prev_cache_line,
			line_entries);

	/* Update previous head */
	if (prev_cache_line != line_entries) {
		ocf_metadata_set_collision_prev(cache, prev_cache_line,
				cache_line);
	}

	/* Update hash Table: hash table contains pointer to
	 * collision table so it contains indexes in collision table
	 */
	ocf_metadata_set_hash(cache, hash, cache_line);
}

/*
 *
 */
void ocf_metadata_remove_from_collision(struct ocf_cache *cache,
		ocf_cache_line_t line, ocf_part_id_t part_id)
{
	ocf_core_id_t core_id;
	uint64_t core_line;
	ocf_cache_line_t hash_father;
	ocf_cache_line_t prev_line, next_line;
	ocf_cache_line_t line_entries =
			ocf_metadata_line_count(&cache->metadata);
	ocf_cache_line_t hash_entries =
			ocf_metadata_hash_entries(&cache->metadata);

	ENV_BUG_ON(!(line < line_entries));

	ocf_metadata_get_collision_info(cache, line, &next_line, &prev_line);

	/* Update previous node if any. */
	if (prev_line != line_entries)
		ocf_metadata_set_collision_next(cache, prev_line, next_line);

	/* Update next node if any. */
	if (next_line != line_entries)
		ocf_metadata_set_collision_prev(cache, next_line, prev_line);

	ocf_metadata_get_core_info(cache, line, &core_id, &core_line);

	/* Update hash table, because if it was pointing to the given node it
	 * must now point to the given's node next
	 */
	hash_father = ocf_metadata_hash_func(cache, core_line, core_id);
	ENV_BUG_ON(!(hash_father < hash_entries));

	if (ocf_metadata_get_hash(cache, hash_father) == line)
		ocf_metadata_set_hash(cache, hash_father, next_line);

	ocf_metadata_set_collision_info(cache, line,
			line_entries, line_entries);

	ocf_metadata_set_core_info(cache, line,
			OCF_CORE_NUM, ULLONG_MAX);
}

/* must be called under global metadata read(shared) lock */
void ocf_metadata_start_collision_shared_access(struct ocf_cache *cache,
		ocf_cache_line_t line)
{
	struct ocf_metadata_ctrl *ctrl =
		(struct ocf_metadata_ctrl *) cache->metadata.priv;
	struct ocf_metadata_raw *raw =
			&ctrl->raw_desc[metadata_segment_collision];
	uint32_t page = ocf_metadata_raw_page(raw, line);

	ocf_metadata_raw_page_lock_modify(raw, page);
}

/* must be called under  global metadata read(shared) lock */
void ocf_metadata_end_collision_shared_access(struct ocf_cache *cache,
		ocf_cache_line_t line)
{
	struct ocf_metadata_ctrl *ctrl =
		(struct ocf_metadata_ctrl *) cache->metadata.priv;
	struct ocf_metadata_raw *raw =
			&ctrl->raw_desc[metadata_segment_collision];
	uint32_t page = ocf_metadata_raw_page(raw, line);

	ocf_metadata_raw_page_unlock_modify(raw, page);
}


