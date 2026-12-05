/*
 * Copyright(c) 2012-2022 Intel Corporation
 * Copyright(c) 2023-2025 Huawei Technologies Co., Ltd.
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf_env.h"
#include "ocf_space.h"
#include "ocf_env_refcnt.h"
#include "ocf_lru.h"
#include "utils/utils_cleaner.h"
#include "utils/utils_cache_line.h"
#include "utils/utils_generator.h"
#include "utils/utils_parallelize.h"
#include "concurrency/ocf_concurrency.h"
#include "concurrency/ocf_metadata_concurrency.h"
#include "mngt/ocf_mngt_common.h"
#include "engine/engine_zero.h"
#include "ocf_cache_priv.h"
#include "ocf_request.h"
#include "engine/engine_common.h"
#include "utils/utils_user_part.h"
#include "prefetch/ocf_prefetch_priv.h"

#define OCF_LRU_MAX_LRU_ELEMENT_IDX 256

static const ocf_cache_line_t end_marker = OCF_CACHE_LINE_INVALID;

/* update list last_hot index. returns pivot element (the one for which hot
 * status effectively changes during balancing). */
static inline ocf_cache_line_t balance_update_last_hot(ocf_cache_t cache,
		struct ocf_lru_list *list, int change)
{
	ocf_cache_line_t last_hot_new, last_hot_old;

	last_hot_old = list->last_hot;

	if (change > 0) {
		ENV_BUG_ON(change != 1);

		if (unlikely(list->last_hot == end_marker)) {
			last_hot_new = list->head;
		} else {
			last_hot_new = ocf_metadata_get_lru(cache,
					list->last_hot)->next;
			ENV_BUG_ON(last_hot_new == end_marker);
		}
	} else if (change < 0) {
		ENV_BUG_ON(change != -1);
		ENV_BUG_ON(list->last_hot == end_marker);

		last_hot_new = ocf_metadata_get_lru(cache, list->last_hot)->prev;
	} else {
		last_hot_new = list->last_hot;
	}

	list->last_hot = last_hot_new;

	if (change == 0)
		return end_marker;

	return (change > 0) ? list->last_hot : last_hot_old;
}

/* Increase / decrease number of hot elements to achieve target count.
 * Asssumes that the list has hot element clustered together at the
 * head of the list.
 */
static void balance_lru_list(ocf_cache_t cache, struct ocf_lru_list *list)
{
	unsigned target_hot_count = list->num_nodes / OCF_LRU_HOT_RATIO;
	int change = target_hot_count - list->num_hot;
	ocf_cache_line_t pivot;

	if (!list->track_hot)
		return;

	/* 1 - update hot counter */
	list->num_hot = target_hot_count;

	/* 2 - update last hot */
	pivot = balance_update_last_hot(cache, list, change);

	/* 3 - change hot bit for cacheline at the end of hot list */
	if (pivot != end_marker)
		ocf_metadata_get_lru(cache, pivot)->hot = (change >= 0);
}

/* Adds the given collision_index to the _head_ of the LRU list */
static void add_lru_head_nobalance(ocf_cache_t cache,
		struct ocf_lru_list *list,
		unsigned int collision_index)
{
	struct ocf_lru_meta *node;
	unsigned int curr_head_index;

	ENV_BUG_ON(collision_index == end_marker);

	node = ocf_metadata_get_lru(cache, collision_index);
	node->hot = false;

	/* First node to be added/ */
	if (!list->num_nodes)  {
		list->head = collision_index;
		list->tail = collision_index;

		node->next = end_marker;
		node->prev = end_marker;

		list->num_nodes = 1;
	} else {
		struct ocf_lru_meta *curr_head;

		/* Not the first node to be added. */
		curr_head_index = list->head;

		ENV_BUG_ON(curr_head_index == end_marker);

		curr_head = ocf_metadata_get_lru(cache, curr_head_index);

		node->next = curr_head_index;
		node->prev = end_marker;
		curr_head->prev = collision_index;
		if (list->track_hot) {
			node->hot = true;
			if (!curr_head->hot)
				list->last_hot = collision_index;
			++list->num_hot;
		}

		list->head = collision_index;

		++list->num_nodes;
	}
}

static void add_lru_head(ocf_cache_t cache, struct ocf_lru_list *list,
		ocf_cache_line_t collision_index)
{
	add_lru_head_nobalance(cache, list, collision_index);
	balance_lru_list(cache, list);
}

/* Adds the given collision_index to the _tail_ of the LRU list as cold */
static void add_lru_tail(ocf_cache_t cache, struct ocf_lru_list *list,
		ocf_cache_line_t collision_index)
{
	struct ocf_lru_meta *node;

	ENV_BUG_ON(collision_index == end_marker);

	node = ocf_metadata_get_lru(cache, collision_index);
	node->hot = false;
	node->next = end_marker;

	if (!list->num_nodes) {
		list->head = collision_index;
		node->prev = end_marker;
	} else {
		ENV_BUG_ON(list->tail == end_marker);

		node->prev = list->tail;
		ocf_metadata_get_lru(cache, list->tail)->next = collision_index;
	}

	list->tail = collision_index;
	++list->num_nodes;

	balance_lru_list(cache, list);
}

/* update list global pointers and node neighbours to reflect removal */
static inline void remove_update_ptrs(ocf_cache_t cache,
		struct ocf_lru_list *list, ocf_cache_line_t collision_index,
		struct ocf_lru_meta *node)
{
	uint32_t next_lru_node = node->next;
	uint32_t prev_lru_node = node->prev;
	struct ocf_lru_meta *next_node;
	struct ocf_lru_meta *prev_node;
	bool is_head = (node->prev == end_marker);
	bool is_tail = (node->next == end_marker);

	if (is_head && is_tail) {
		list->head = end_marker;
		list->tail = end_marker;
	} else if (is_head) {
		list->head = next_lru_node;
		next_node = ocf_metadata_get_lru(cache, next_lru_node);
		next_node->prev = end_marker;
	} else if (is_tail) {
		list->tail = prev_lru_node;
		prev_node = ocf_metadata_get_lru(cache, prev_lru_node);
		prev_node->next = end_marker;
	} else {
		next_node = ocf_metadata_get_lru(cache, next_lru_node);
		prev_node = ocf_metadata_get_lru(cache, prev_lru_node);
		prev_node->next = node->next;
		next_node->prev = node->prev;
	}

	if (list->last_hot == collision_index)
		list->last_hot = prev_lru_node;
}

/* Deletes the node with the given collision_index from the lru list */
static void remove_lru_list_nobalance(ocf_cache_t cache,
		struct ocf_lru_list *list,
		ocf_cache_line_t collision_index)
{
	int is_head = 0, is_tail = 0;
	struct ocf_lru_meta *node;

	ENV_BUG_ON(collision_index == end_marker);

	node = ocf_metadata_get_lru(cache, collision_index);

	is_head = (list->head == collision_index);
	is_tail = (list->tail == collision_index);

	ENV_BUG_ON(is_head == (node->prev != end_marker));
	ENV_BUG_ON(is_tail == (node->next != end_marker));

	remove_update_ptrs(cache, list, collision_index, node);

	--list->num_nodes;
	if (node->hot)
		--list->num_hot;

	node->next = end_marker;
	node->prev = end_marker;
	node->hot = false;
}

static void ocf_lru_remove_locked(ocf_cache_t cache, struct ocf_lru_list *list,
		ocf_cache_line_t cline)
{
	remove_lru_list_nobalance(cache, list, cline);
	balance_lru_list(cache, list);
}

void ocf_lru_detach(ocf_cache_t cache, struct ocf_part *part,
		ocf_cache_line_t cline)
{
	ocf_lru_repart(cache, cline, part, &cache->free_detached);
}

void ocf_lru_restore(ocf_cache_t cache, ocf_cache_line_t cline)
{
	ocf_lru_repart(cache, cline, &cache->free_detached, &cache->free);
}

static void ocf_lru_set_hot(ocf_cache_t cache, struct ocf_lru_list *list,
		ocf_cache_line_t cline)
{
	remove_lru_list_nobalance(cache, list, cline);
	add_lru_head_nobalance(cache, list, cline);
	balance_lru_list(cache, list);
}

void ocf_lru_init_cline(ocf_cache_t cache, ocf_cache_line_t cline)
{
	struct ocf_lru_meta *node;

	node = ocf_metadata_get_lru(cache, cline);

	node->hot = false;
	node->prev = end_marker;
	node->next = end_marker;
}

struct ocf_lru_list *ocf_lru_get_list(struct ocf_part *part,
		uint32_t lru_idx, bool clean)
{
	if (part->id == PARTITION_FREELIST)
		clean = true;

	return clean ? &part->runtime->lru[lru_idx].clean :
			&part->runtime->lru[lru_idx].dirty;
}

static inline struct ocf_lru_list *lru_get_cline_list(ocf_cache_t cache,
		ocf_cache_line_t cline)
{
	uint32_t lru_list = OCF_LRU_GET_LIST_INDEX(cline);
	ocf_part_id_t part_id;
	struct ocf_part *part;

	part_id = ocf_metadata_get_partition_id(cache, cline);

	ENV_BUG_ON(part_id > OCF_USER_IO_CLASS_MAX);
	part = &cache->user_parts[part_id].part;

	return ocf_lru_get_list(part, lru_list,
			!metadata_test_dirty(cache, cline));
}

void ocf_lru_add(ocf_cache_t cache, ocf_cache_line_t cline)
{
	struct ocf_lru_list *list = lru_get_cline_list(cache, cline);

	add_lru_head(cache, list, cline);
}

static inline void ocf_lru_move(ocf_cache_t cache, ocf_cache_line_t cline,
		struct ocf_lru_list *src_list, struct ocf_lru_list *dst_list)
{
	ocf_lru_remove_locked(cache, src_list, cline);
	add_lru_head(cache, dst_list, cline);
}

static void ocf_lru_repart_locked(ocf_cache_t cache, ocf_cache_line_t cline,
		struct ocf_part *src_part, struct ocf_part *dst_part)
{
	uint32_t lru_list = OCF_LRU_GET_LIST_INDEX(cline);
	struct ocf_lru_list *src_list, *dst_list;
	bool clean;

	clean = !metadata_test_dirty(cache, cline);
	src_list = ocf_lru_get_list(src_part, lru_list, clean);
	dst_list = ocf_lru_get_list(dst_part, lru_list, clean);

	ocf_lru_move(cache, cline, src_list, dst_list);
	ocf_metadata_set_partition_id(cache, cline, dst_part->id);
	env_atomic_dec(&src_part->runtime->curr_size);
	env_atomic_inc(&dst_part->runtime->curr_size);
}

void ocf_lru_repart(ocf_cache_t cache, ocf_cache_line_t cline,
		struct ocf_part *src_part, struct ocf_part *dst_part)
{
	uint32_t lru_list = OCF_LRU_GET_LIST_INDEX(cline);

	OCF_METADATA_LRU_LOCK(lru_list);
	ocf_lru_repart_locked(cache, cline, src_part, dst_part);
	OCF_METADATA_LRU_UNLOCK(lru_list);
}

/* the caller must hold exclusive metadata access */
void ocf_lru_repart_cold(ocf_cache_t cache, ocf_cache_line_t cline,
		struct ocf_part *src_part, struct ocf_part *dst_part)
{
	uint32_t lru_list = OCF_LRU_GET_LIST_INDEX(cline);
	struct ocf_lru_list *src_list, *dst_list;
	bool clean;

	clean = !metadata_test_dirty(cache, cline);
	src_list = ocf_lru_get_list(src_part, lru_list, clean);
	dst_list = ocf_lru_get_list(dst_part, lru_list, clean);

	ocf_lru_remove_locked(cache, src_list, cline);
	add_lru_tail(cache, dst_list, cline);
	ocf_metadata_set_partition_id(cache, cline, dst_part->id);
	env_atomic_dec(&src_part->runtime->curr_size);
	env_atomic_inc(&dst_part->runtime->curr_size);
}

/* the caller must hold the metadata lock */
void ocf_lru_rm_cline(ocf_cache_t cache, ocf_cache_line_t cline)
{
	ocf_part_id_t part_id = ocf_metadata_get_partition_id(cache, cline);
	struct ocf_part *part = &cache->user_parts[part_id].part;

	ocf_lru_repart(cache, cline, part, &cache->free);
}


static inline void lru_iter_init(struct ocf_lru_iter *iter, ocf_cache_t cache,
		struct ocf_part *part, uint32_t start_lru, bool clean,
		_lru_hash_locked_pfn hash_locked, struct ocf_request *req)
{
	uint32_t i;

	/* entire iterator implementation depends on gcc builtins for
	   bit operations which works on 64 bit integers at most */
	ENV_BUILD_BUG_ON(sizeof(iter->next_avail_lru) * 8 < OCF_NUM_LRU_LISTS);

	iter->cache = cache;
	iter->c = ocf_cache_line_concurrency(cache);
	iter->part = part;
	/* set iterator value to start_lru - 1 modulo OCF_NUM_LRU_LISTS */
	iter->lru_idx = (start_lru + OCF_NUM_LRU_LISTS - 1) %
			OCF_NUM_LRU_LISTS;
	iter->lru_element_idx = 0;
	iter->num_avail_lrus = OCF_NUM_LRU_LISTS;
	iter->next_avail_lru = ((1ULL << OCF_NUM_LRU_LISTS) - 1);
	iter->clean = clean;
	iter->hash_locked = hash_locked;
	iter->req = req;

	for (i = 0; i < OCF_NUM_LRU_LISTS; i++)
		iter->curr_cline[i] = ocf_lru_get_list(part, i, clean)->tail;
}

static inline void lru_iter_cleaning_init(struct ocf_lru_iter *iter,
		ocf_cache_t cache, struct ocf_part *part, uint32_t start_lru)
{
	/* Lock cachelines for read, non-exclusive access */
	lru_iter_init(iter, cache, part, start_lru, false, NULL, NULL);
}

static inline void lru_iter_eviction_init(struct ocf_lru_iter *iter,
		ocf_cache_t cache, struct ocf_part *part,
		uint32_t start_lru, struct ocf_request *req)
{
	/* Lock hash buckets for write, cachelines according to user request,
	 * however exclusive cacheline access is needed even in case of read
	 * access. _ocf_lru_evict_hash_locked tells whether given hash bucket
	 * is already locked as part of request hash locking (to avoid attempt
	 * to acquire the same hash bucket lock twice) */
	lru_iter_init(iter, cache, part, start_lru, true, ocf_req_hash_in_range,
			req);
}

static inline void _lru_iter_advance_list(struct ocf_lru_iter *iter)
{
	unsigned increment;

	increment = __builtin_ffsll(iter->next_avail_lru);
	iter->next_avail_lru = ocf_rotate_right(iter->next_avail_lru,
			increment, OCF_NUM_LRU_LISTS);
	iter->lru_idx = (iter->lru_idx + increment) % OCF_NUM_LRU_LISTS;
}

static inline bool _lru_lru_is_empty(struct ocf_lru_iter *iter)
{
	return !(iter->next_avail_lru & (1ULL << (OCF_NUM_LRU_LISTS - 1)));
}

static inline uint32_t lru_iter_advance(struct ocf_lru_iter *iter)
{
	iter->lru_element_idx++;
	if ((iter->lru_element_idx >= OCF_LRU_MAX_LRU_ELEMENT_IDX)
			|| _lru_lru_is_empty(iter)) {
		_lru_iter_advance_list(iter);
		iter->lru_element_idx = 0;
	}
	return iter->lru_idx;
}

static inline void _lru_lru_set_empty(struct ocf_lru_iter *iter)
{
	iter->next_avail_lru &= ~(1ULL << (OCF_NUM_LRU_LISTS - 1));
	iter->num_avail_lrus--;
}

static inline bool _lru_lru_all_empty(struct ocf_lru_iter *iter)
{
	return iter->num_avail_lrus == 0;
}

static inline bool _lru_trylock_hash(struct ocf_lru_iter *iter,
		ocf_core_id_t core_id, uint64_t core_line)
{
	if (iter->hash_locked != NULL && iter->hash_locked(
				iter->req, core_id, core_line)) {
		return true;
	}

	return ocf_hb_cline_naked_trylock_wr(
			&iter->cache->metadata_lock,
			core_id, core_line);
}

static inline void _lru_unlock_hash(struct ocf_lru_iter *iter,
		ocf_core_id_t core_id, uint64_t core_line)
{
	if (iter->hash_locked != NULL && iter->hash_locked(
				iter->req, core_id, core_line)) {
		return;
	}

	ocf_hb_cline_naked_unlock_wr(
			&iter->cache->metadata_lock,
			core_id, core_line);
}

static inline bool _lru_iter_eviction_lock(struct ocf_lru_iter *iter,
		ocf_cache_line_t cache_line,
		ocf_core_id_t *core_id, uint64_t *core_line)

{
	struct ocf_request *req = iter->req;

	if (!ocf_cache_line_try_lock_wr(iter->c, cache_line))
		return false;

	ocf_metadata_get_core_info(iter->cache, cache_line,
		core_id, core_line);

	/* avoid evicting current request target cachelines */
	if (*core_id == ocf_core_get_id(req->core) &&
			*core_line >= req->core_line_first &&
			*core_line <= req->core_line_last) {
		ocf_cache_line_unlock_wr(iter->c, cache_line);
		return false;
	}

	if (!_lru_trylock_hash(iter, *core_id, *core_line)) {
		ocf_cache_line_unlock_wr(iter->c, cache_line);
		return false;
	}

	if (ocf_cache_line_are_waiters(iter->c, cache_line)) {
		_lru_unlock_hash(iter, *core_id, *core_line);
		ocf_cache_line_unlock_wr(iter->c, cache_line);
		return false;
	}

	return true;
}

/* Get next clean cacheline from tail of lru lists. Caller must not hold any
 * lru list lock.
 * - the function doesn't return cache lines from freelist
 * - returned cacheline is write locked
 * - returned cacheline has the corresponding metadata hash bucket write locked
 * - cacheline is moved to the head of destination partition lru list before
 *   being returned.
 * All this is packed into a single function to lock LRU list once per each
 * replaced cacheline.
 **/
static inline ocf_cache_line_t lru_req_next_cline(struct ocf_request *req,
		ocf_cache_t cache, struct ocf_lru_iter *iter,
		ocf_cache_line_t cline, struct ocf_part *dst_part,
		ocf_core_id_t *core_id, uint64_t *core_line,
		ocf_part_id_t *src_part_id)
{
	uint32_t curr_lru = OCF_LRU_GET_LIST_INDEX(cline);
	struct ocf_alock *c = iter->c;
	struct ocf_part *part;
	ocf_cache_line_t ret = end_marker;
	ocf_core_id_t t_core_id;
	uint64_t t_core_line;
	ocf_part_id_t tmp_part_id;

	ocf_metadata_lru_lock(&cache->metadata_lock, curr_lru);

	tmp_part_id = ocf_metadata_get_partition_id(cache, cline);
	if (tmp_part_id == PARTITION_FREELIST)
		goto lru_wr_unlock;

	if (!cache->user_parts[tmp_part_id].config->flags.eviction)
		goto lru_wr_unlock;

	if (!ocf_cache_line_try_lock_wr(c, cline))
		goto lru_wr_unlock;

	ocf_metadata_get_core_info(cache, cline, &t_core_id, &t_core_line);
	if ((t_core_id == ocf_core_get_id(req->core))
		&& (t_core_line >= req->core_line_first)
		&& (t_core_line <= req->core_line_last))
		goto line_unlock_wr;

	if (ocf_metadata_get_lru(cache, cline)->hot)
		goto line_unlock_wr;

	if (metadata_test_dirty(cache, cline))
		goto line_unlock_wr;

	*src_part_id = tmp_part_id;

	if (!_lru_trylock_hash(iter, t_core_id, t_core_line))
		goto line_unlock_wr;
	*core_id = t_core_id;
	*core_line = t_core_line;
	part = &cache->user_parts[*src_part_id].part;

	ocf_prefetch_account_victim(cache, ocf_cache_get_core(cache, t_core_id),
			*src_part_id, dst_part->id);

	if (dst_part->id != *src_part_id) {
		ocf_lru_repart_locked(cache, cline, part, dst_part);
	} else {
		ocf_lru_set_hot(cache,
			lru_get_cline_list(cache, cline), cline);
	}

	lru_iter_advance(iter);
	ret = cline;

line_unlock_wr:
	if (ret == end_marker)
		ocf_cache_line_unlock_wr(c, cline);
lru_wr_unlock:
	ocf_metadata_lru_unlock(&cache->metadata_lock, curr_lru);
	return ret;
}

/* Get next clean cacheline from tail of free lru lists. Caller must not hold
 * any lru list lock.
 * - returned cacheline is write locked
 * - returned cacheline has the corresponding metadata hash bucket write locked
 * - cacheline is moved to the head of destination partition lru list before
 *   being returned.
 * All this is packed into a single function to lock LRU list once per each
 * usage.
 **/
static inline ocf_cache_line_t lru_iter_eviction_next(struct ocf_lru_iter *iter,
		struct ocf_part *dst_part, ocf_core_id_t *core_id,
		uint64_t *core_line)
{
	uint32_t curr_lru;
	ocf_cache_line_t cline;
	ocf_cache_t cache = iter->cache;
	struct ocf_part *part = iter->part;
	struct ocf_lru_list *list;

	do {
		lru_iter_advance(iter);
		curr_lru = iter->lru_idx;

		ocf_metadata_lru_lock(&cache->metadata_lock, curr_lru);

		list = ocf_lru_get_list(part, curr_lru, iter->clean);

		cline = list->tail;
		while (cline != end_marker && !_lru_iter_eviction_lock(iter,
				cline, core_id, core_line)) {
			cline = ocf_metadata_get_lru(iter->cache, cline)->prev;
		}

		if (cline != end_marker) {
			ocf_prefetch_account_victim(cache,
					ocf_cache_get_core(cache, *core_id),
					part->id, dst_part->id);

			if (dst_part != part) {
				ocf_lru_repart_locked(cache, cline, part,
						dst_part);
			} else {
				ocf_lru_set_hot(cache, list, cline);
			}
		}

		ocf_metadata_lru_unlock(&cache->metadata_lock, curr_lru);

		if (cline == end_marker && !_lru_lru_is_empty(iter)) {
			/* mark list as empty */
			_lru_lru_set_empty(iter);
		}
	} while (cline == end_marker && !_lru_lru_all_empty(iter));

	return cline;
}

/* Get next clean cacheline from tail of free lru lists. Caller must not hold
 * any lru list lock.
 * - returned cacheline is write locked
 * - cacheline is moved to the head of destination partition lru list before
 *   being returned.
 * All this is packed into a single function to lock LRU list once per each
 * replaced cacheline.
 **/
static inline ocf_cache_line_t lru_iter_free_next(struct ocf_lru_iter *iter,
		struct ocf_part *dst_part)
{
	uint32_t curr_lru;
	ocf_cache_line_t cline;
	ocf_cache_t cache = iter->cache;
	struct ocf_part *free = iter->part;
	struct ocf_lru_list *list;

	ENV_BUG_ON(dst_part == free);

	do {
		lru_iter_advance(iter);
		curr_lru = iter->lru_idx;

		ocf_metadata_lru_lock(&cache->metadata_lock, curr_lru);

		list = ocf_lru_get_list(free, curr_lru, true);

		cline = list->tail;
		while (cline != end_marker && !ocf_cache_line_try_lock_wr(
				iter->c, cline)) {
			cline = ocf_metadata_get_lru(iter->cache, cline)->prev;
		}

		if (cline != end_marker) {
			ocf_lru_repart_locked(cache, cline, free, dst_part);
		}

		ocf_metadata_lru_unlock(&cache->metadata_lock, curr_lru);

		if (cline == end_marker && !_lru_lru_is_empty(iter)) {
			/* mark list as empty */
			_lru_lru_set_empty(iter);
		}
	} while (cline == end_marker && !_lru_lru_all_empty(iter));

	return cline;
}

/* Get next dirty cacheline from tail of lru lists. Caller must hold all
 * lru list locks during entire iteration proces. Returned cacheline
 * is read or write locked, depending on iter->write_lock */
static inline ocf_cache_line_t lru_iter_cleaning_next(struct ocf_lru_iter *iter)
{
	uint32_t curr_lru;
	ocf_cache_line_t  cline;

	do {
		lru_iter_advance(iter);
		curr_lru = iter->lru_idx;
		cline = iter->curr_cline[curr_lru];

		while (cline != end_marker && ! ocf_cache_line_try_lock_rd(
				iter->c, cline)) {
			cline = ocf_metadata_get_lru(iter->cache, cline)->prev;
		}
		if (cline != end_marker) {
			iter->curr_cline[curr_lru] =
				ocf_metadata_get_lru(iter->cache , cline)->prev;
		}

		if (cline == end_marker && !_lru_lru_is_empty(iter)) {
			/* mark list as empty */
			_lru_lru_set_empty(iter);
		}
	} while (cline == end_marker && !_lru_lru_all_empty(iter));

	return cline;
}

static void ocf_lru_clean_end(void *private_data, int error)
{
	struct ocf_part_cleaning_ctx *ctx = private_data;
	struct flush_data *entries = ctx->entries;
	unsigned i;

	for (i = 0; i < OCF_EVICTION_CLEAN_SIZE; i++) {
		if (entries[i].cache_line == end_marker)
			break;
		ocf_cache_line_unlock_rd(
				ctx->cache->device->concurrency.cache_line,
				entries[i].cache_line);
	}

	env_atomic_set(&ctx->cleaner_running, 0);
	env_refcnt_dec(&ctx->counter);
}

void ocf_lru_clean(ocf_cache_t cache, struct ocf_user_part *user_part,
		ocf_queue_t io_queue, uint32_t count)
{
	struct ocf_part_cleaning_ctx *ctx = &user_part->cleaning;
	struct ocf_cleaner_attribs attribs = {
		.lock_cacheline = false,

		.cmpl_context = ctx,
		.cmpl_fn = ocf_lru_clean_end,

		.io_queue = io_queue
	};
	struct flush_data *entries = ctx->entries;
	struct ocf_lru_iter iter;
	unsigned lru_idx;
	unsigned i;
	unsigned lock_idx;

	if (ocf_mngt_cache_is_locked(cache))
		return;

	if (unlikely(!env_refcnt_inc(&ctx->counter))) {
		/* cleaner disabled by management operation */
		return;
	}

	if (env_atomic_cmpxchg(&ctx->cleaner_running, 0, 1) != 0) {
		/* cleaning already running for this partition */
		env_refcnt_dec(&ctx->counter);
		return;
	}

	ctx->cache = cache;
	lru_idx = io_queue->lru_idx++ % OCF_NUM_LRU_LISTS;

	lock_idx = ocf_metadata_concurrency_next_idx(io_queue);
	ocf_metadata_start_shared_access(&cache->metadata_lock, lock_idx);

	OCF_METADATA_LRU_LOCK_ALL();

	lru_iter_cleaning_init(&iter, cache, &user_part->part, lru_idx);
	count = min(count, OCF_EVICTION_CLEAN_SIZE);
	for (i = 0; i < count; i++) {
		entries[i].cache_line = lru_iter_cleaning_next(&iter);
		if (entries[i].cache_line == end_marker)
			break;
		ocf_metadata_get_core_info(cache, entries[i].cache_line,
				&entries[i].core_id, &entries[i].core_line);
	}

	OCF_METADATA_LRU_UNLOCK_ALL();

	ocf_metadata_end_shared_access(&cache->metadata_lock, lock_idx);

	if (i == 0) {
		env_atomic_set(&ctx->cleaner_running, 0);
		env_refcnt_dec(&ctx->counter);
		return;
	}

	ocf_cleaner_sort_flush_data(entries, i);
	ocf_cleaner_do_flush_data_async(cache, entries, i, &attribs);
}

static void ocf_lru_invalidate(ocf_cache_t cache, ocf_cache_line_t cline,
	ocf_core_id_t core_id, ocf_part_id_t part_id)
{
	ocf_core_t core;

	ocf_metadata_start_collision_shared_access(
			cache, cline);
	metadata_clear_valid_sec(cache, cline, 0,
			ocf_line_end_block(cache));
	ocf_metadata_remove_from_collision(cache, cline, part_id);
	ocf_metadata_end_collision_shared_access(
			cache, cline);

	core = ocf_cache_get_core(cache, core_id);
	env_atomic_dec(&core->runtime_meta->cached_clines);
	env_atomic_dec(&core->runtime_meta->
			part_counters[part_id].cached_clines);
}

/* Assign cachelines from src_part to the request req. src_part is either
 * user partition (if inserted in the cache) or freelist partition. In case
 * of user partition mapped cachelines are invalidated (evicted from the cache)
 * before remaping.
 * NOTE: the caller must hold the metadata read lock and hash bucket write
 * lock for the entire request LBA range.
 * NOTE: all cachelines assigned to the request in this function are marked
 * as LOOKUP_REMAPPED and are write locked.
 */
uint32_t ocf_lru_req_clines(struct ocf_request *req,
		struct ocf_part *src_part, uint32_t cline_no)
{
	struct ocf_alock* alock;
	struct ocf_lru_iter iter;
	uint32_t i;
	ocf_cache_line_t cline = end_marker;
	uint64_t core_line;
	ocf_core_id_t core_id;
	ocf_cache_t cache = req->cache;
	unsigned lru_idx;
	unsigned req_idx = 0;
	struct ocf_part *dst_part;
	ocf_part_id_t actual_src_part_id;
	uint32_t dst_max_size;

	if (cline_no == 0)
		return 0;

	dst_max_size = ocf_user_part_get_max_size(cache,
			&cache->user_parts[req->part_id]);

	if (unlikely(ocf_engine_unmapped_count(req) < cline_no)) {
		ocf_cache_log(req->cache, log_err, "Not enough space in"
				"request: unmapped %u, requested %u",
				ocf_engine_unmapped_count(req),
				cline_no);
		ENV_BUG();
	}

	ENV_BUG_ON(req->part_id == PARTITION_FREELIST);
	dst_part = &cache->user_parts[req->part_id].part;

	lru_idx = req->io_queue->lru_idx++ % OCF_NUM_LRU_LISTS;

	lru_iter_eviction_init(&iter, cache, src_part, lru_idx, req);

	i = 0;
	while (i < cline_no) {
		if (src_part->id != PARTITION_FREELIST) {
			/*
			 * Check if there is a sequential successor line.
			 * We know that end_marker > number of cache lines,
			 * so this is also an end_marker check.
			 */
			if (cline < cache->conf_meta->cachelines - 1) {
				cline = lru_req_next_cline(req, cache, &iter,
						cline + 1, dst_part,
						&core_id, &core_line,
						&actual_src_part_id);
				if (cline != end_marker)
					goto got_cline;
			}
			actual_src_part_id = src_part->id;
			cline = lru_iter_eviction_next(&iter, dst_part, &core_id,
					&core_line);
		} else {
			actual_src_part_id = src_part->id;
			cline = lru_iter_free_next(&iter, dst_part);
		}

		if (cline == end_marker)
			break;
got_cline:
		ENV_BUG_ON(!ocf_cache_line_is_used(iter.c, cline));
		ENV_BUG_ON(metadata_test_dirty(cache, cline));

		/* TODO: if atomic mode is restored, need to zero metadata
		 * before proceeding with cleaning (see version <= 20.12) */

		/* find next unmapped cacheline in request */
		while (req_idx + 1 < req->core_line_count &&
				req->map[req_idx].status != LOOKUP_MISS) {
			req_idx++;
		}

		ENV_BUG_ON(req->map[req_idx].status != LOOKUP_MISS);

		if (actual_src_part_id != PARTITION_FREELIST) {
			ocf_lru_invalidate(cache, cline, core_id,
				actual_src_part_id);
			_lru_unlock_hash(&iter, core_id, core_line);
		}

		ocf_map_cache_line(req, req_idx, cline);

		req->map[req_idx].status = LOOKUP_REMAPPED;
		ocf_engine_patch_req_info(cache, req, req_idx);

		alock = ocf_cache_line_concurrency(iter.cache);
		ocf_alock_mark_index_locked(alock, req, req_idx, true);
		req->alock_rw = OCF_WRITE;

		++req_idx;
		++i;

		/*
		 * When allocating from freelist or another partition (not
		 * self-eviction), curr_size was incremented. Stop if the
		 * destination partition has reached its occupancy limit.
		 * This bounds the TOCTOU race in ocf_user_part_has_space()
		 * to at most OCF_NUM_LRU_LISTS cache lines of overshoot.
		 */
		if (actual_src_part_id != dst_part->id &&
				(uint32_t)env_atomic_read(
				&dst_part->runtime->curr_size) >=
				dst_max_size) {
			break;
		}

		/* Number of cachelines to evict have to match space in the
		 * request */
		ENV_BUG_ON(req_idx == req->core_line_count && i != cline_no);
	}

	return i;
}

/* the caller must hold the metadata lock */
void ocf_lru_hot_cline(ocf_cache_t cache, ocf_cache_line_t cline)
{
	const uint32_t lru_list = OCF_LRU_GET_LIST_INDEX(cline);
	struct ocf_lru_meta *node;
	struct ocf_lru_list *list;
	struct ocf_part *part;
	bool clean;

	node = ocf_metadata_get_lru(cache, cline);

	/*
	 * We skip read lock here, as there is no real negative
	 * consequence of occasionally skipping ocf_lru_set_hot()
	 * for a line that just became cold, or calling it for a
	 * line that just turned hot. In return we avoid expensive
	 * locking on a very common code path.
	 */
	if (node->hot)
		return;

	part = &cache->user_parts[node->partition_id].part;
	clean = !metadata_test_dirty(cache, cline);
	list = ocf_lru_get_list(part, lru_list, clean);

	OCF_METADATA_LRU_LOCK(lru_list);

	/* cacheline must be on the list when set_hot gets called */
	ENV_BUG_ON(node->next == end_marker && list->tail != cline);
	ENV_BUG_ON(node->prev == end_marker && list->head != cline);

	ocf_lru_set_hot(cache, list, cline);

	OCF_METADATA_LRU_UNLOCK(lru_list);
}

static inline void _lru_init(struct ocf_lru_list *list, bool track_hot)
{
	list->num_nodes = 0;
	list->head = end_marker;
	list->tail = end_marker;
	list->num_hot = 0;
	list->last_hot = end_marker;
	list->track_hot = track_hot;
}

void ocf_lru_init(ocf_cache_t cache, struct ocf_part *part)
{
	struct ocf_lru_list *clean_list;
	struct ocf_lru_list *dirty_list;
	uint32_t i;

	for (i = 0; i < OCF_NUM_LRU_LISTS; i++) {
		clean_list = ocf_lru_get_list(part, i, true);
		dirty_list = ocf_lru_get_list(part, i, false);

		if (part->id == PARTITION_FREELIST) {
			_lru_init(clean_list, false);
		} else {
			_lru_init(clean_list, true);
			_lru_init(dirty_list, true);
		}
	}

	env_atomic_set(&part->runtime->curr_size, 0);
	env_atomic_set(&part->runtime->evict_counter, 0);
}

void ocf_lru_clean_cline(ocf_cache_t cache, struct ocf_part *part,
		ocf_cache_line_t cline)
{
	uint32_t lru_list = OCF_LRU_GET_LIST_INDEX(cline);
	struct ocf_lru_list *clean_list;
	struct ocf_lru_list *dirty_list;

	clean_list = ocf_lru_get_list(part, lru_list, true);
	dirty_list = ocf_lru_get_list(part, lru_list, false);

	OCF_METADATA_LRU_LOCK(lru_list);

	ocf_lru_remove_locked(cache, dirty_list, cline);
	add_lru_head(cache, clean_list, cline);

	OCF_METADATA_LRU_UNLOCK(lru_list);
}

void ocf_lru_dirty_cline(ocf_cache_t cache, struct ocf_part *part,
		ocf_cache_line_t cline)
{
	uint32_t lru_list = OCF_LRU_GET_LIST_INDEX(cline);
	struct ocf_lru_list *clean_list;
	struct ocf_lru_list *dirty_list;

	clean_list = ocf_lru_get_list(part, lru_list, true);
	dirty_list = ocf_lru_get_list(part, lru_list, false);

	OCF_METADATA_LRU_LOCK(lru_list);

	ocf_lru_remove_locked(cache, clean_list, cline);
	add_lru_head(cache, dirty_list, cline);

	OCF_METADATA_LRU_UNLOCK(lru_list);
}

struct ocf_lru_populate_context {
	ocf_cache_t cache;
	env_atomic curr_size;

	ocf_lru_populate_end_t cmpl;
	void *priv;
};

static ocf_cache_line_t ocf_get_chunk_cline(unsigned lru_idx,
		uint32_t chunk_idx, uint32_t pos)
{
	uint32_t stripe = chunk_idx * OCF_NUM_LRU_LISTS + lru_idx;

	return stripe * OCF_LRU_CHUNK_SIZE + pos;
}

static int ocf_lru_populate_handle(ocf_parallelize_t parallelize,
		void *priv, unsigned shard_id, unsigned shards_cnt)
{
	struct ocf_lru_populate_context *context = priv;
	ocf_cache_t cache = context->cache;
	ocf_cache_line_t cnt, cline;
	ocf_cache_line_t entries = ocf_metadata_line_count(&cache->metadata);
	struct ocf_generator_bisect_state generator;
	struct ocf_lru_list *list;
	unsigned step = 0;
	uint32_t num_full_chunks = entries / OCF_LRU_STRIPE_SIZE;
	uint32_t remainder = entries % OCF_LRU_STRIPE_SIZE;
	uint32_t partial_chunk_lines = 0;
	uint32_t num_chunks, chunk_idx, chunk_lines;
	uint32_t ci, j;
	int result;

	/* Check if this shard has a partial last chunk */
	if (remainder > (uint32_t)shard_id * OCF_LRU_CHUNK_SIZE) {
		partial_chunk_lines = remainder -
				(uint32_t)shard_id * OCF_LRU_CHUNK_SIZE;
		if (partial_chunk_lines > OCF_LRU_CHUNK_SIZE)
			partial_chunk_lines = OCF_LRU_CHUNK_SIZE;
	}

	num_chunks = num_full_chunks + (partial_chunk_lines > 0 ? 1 : 0);
	if (num_chunks == 0)
		return 0;

	result = ocf_generator_bisect_init(&generator, num_chunks, 0);
	if (result)
		return result;

	list = ocf_lru_get_list(&cache->free, shard_id, true);

	cnt = 0;
	for (ci = 0; ci < num_chunks; ci++) {
		chunk_idx = ocf_generator_bisect_next(&generator);

		if (chunk_idx == num_full_chunks)
			chunk_lines = partial_chunk_lines;
		else
			chunk_lines = OCF_LRU_CHUNK_SIZE;

		for (j = 0; j < chunk_lines; j++) {
			OCF_COND_RESCHED_DEFAULT(step);

			cline = ocf_get_chunk_cline(shard_id, chunk_idx, j);
			ENV_BUG_ON(cline >= entries);

			ocf_metadata_set_partition_id(cache, cline,
					PARTITION_FREELIST);

			add_lru_head_nobalance(cache, list, cline);

			cnt++;
		}
	}

	env_atomic_add(cnt, &context->curr_size);

	return 0;
}

static void ocf_lru_populate_finish(ocf_parallelize_t parallelize,
		void *priv, int error)
{
	struct ocf_lru_populate_context *context = priv;

	env_atomic_set(&context->cache->free.runtime->curr_size,
		env_atomic_read(&context->curr_size));

	context->cmpl(context->priv, error);

	ocf_parallelize_destroy(parallelize);
}

/* put invalid cachelines on freelist partition lru list  */
void ocf_lru_populate(ocf_cache_t cache,
		ocf_lru_populate_end_t cmpl, void *priv)
{
	struct ocf_lru_populate_context *context;
	ocf_parallelize_t parallelize;
	int result;

	result = ocf_parallelize_create(&parallelize, cache, OCF_NUM_LRU_LISTS,
			sizeof(*context), ocf_lru_populate_handle,
			ocf_lru_populate_finish, false);
	if (result) {
		cmpl(priv, result);
		return;
	}

	context = ocf_parallelize_get_priv(parallelize);
	context->cache = cache;
	env_atomic_set(&context->curr_size, 0);
	context->cmpl = cmpl;
	context->priv = priv;

	ocf_parallelize_run(parallelize);
}

static bool _is_cache_line_acting(struct ocf_cache *cache,
		uint32_t cache_line, ocf_core_id_t core_id,
		uint64_t start_line, uint64_t end_line)
{
	ocf_core_id_t tmp_core_id;
	uint64_t core_line;

	ocf_metadata_get_core_info(cache, cache_line,
		&tmp_core_id, &core_line);

	if (core_id != OCF_CORE_ID_INVALID) {
		if (core_id != tmp_core_id)
			return false;

		if (core_line < start_line || core_line > end_line)
			return false;

	} else if (tmp_core_id == OCF_CORE_ID_INVALID) {
		return false;
	}

	return true;
}

/*
 * Iterates over cache lines that belong to the core device with
 * core ID = core_id  whose core byte addresses are in the range
 * [start_byte, end_byte] and applies actor(cache, cache_line) to all
 * matching cache lines
 *
 * set partition_id to PARTITION_UNSPECIFIED to not care about partition_id
 *
 * global metadata write lock must be held before calling this function
 */
int ocf_metadata_actor(struct ocf_cache *cache,
		ocf_part_id_t part_id, ocf_core_id_t core_id,
		uint64_t start_byte, uint64_t end_byte,
		ocf_metadata_actor_t actor)
{
	uint32_t step = 0;
	uint64_t start_line, end_line;
	int ret = 0;
	struct ocf_alock *c = ocf_cache_line_concurrency(cache);
	int clean;
	struct ocf_lru_list *list;
	struct ocf_part *part;
	unsigned i, cline;
	struct ocf_lru_meta *node;
	ocf_cache_line_t line_count = ocf_metadata_line_count(&cache->metadata);

	start_line = ocf_bytes_2_lines(cache, start_byte);
	end_line = ocf_bytes_2_lines(cache, end_byte);

	if (part_id == PARTITION_UNSPECIFIED) {
		for (cline = 0; cline < line_count; ++cline) {
			if (_is_cache_line_acting(cache, cline, core_id,
					start_line, end_line)) {
				if (ocf_cache_line_is_used(c, cline))
					ret = -OCF_ERR_AGAIN;
				else
					actor(cache, cline);
			}

			OCF_COND_RESCHED_DEFAULT(step);
		}
		return ret;
	}

	ENV_BUG_ON(part_id == PARTITION_FREELIST);
	part = &cache->user_parts[part_id].part;

	for (i = 0; i < OCF_NUM_LRU_LISTS; i++) {
		for (clean = 0; clean <= 1; clean++) {
			list = ocf_lru_get_list(part, i, clean);

			cline = list->tail;
			while (cline != end_marker) {
				node = ocf_metadata_get_lru(cache, cline);
				if (!_is_cache_line_acting(cache, cline,
						core_id, start_line,
						end_line)) {
					cline = node->prev;
					continue;
				}
				if (ocf_cache_line_is_used(c, cline))
					ret = -OCF_ERR_AGAIN;
				else
					actor(cache, cline);
				cline = node->prev;
				OCF_COND_RESCHED_DEFAULT(step);
			}
		}
	}

	return ret;
}

uint32_t ocf_lru_num_free(ocf_cache_t cache)
{
	return env_atomic_read(&cache->free.runtime->curr_size);
}

void ocf_lru_add_free(ocf_cache_t cache, ocf_cache_line_t cline)
{
	uint32_t lru_list = OCF_LRU_GET_LIST_INDEX(cline);
	struct ocf_lru_list *list;

	list = ocf_lru_get_list(&cache->free, lru_list, true);
	add_lru_head_nobalance(cache, list, cline);
}
