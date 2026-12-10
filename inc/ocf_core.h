/*
 * Copyright(c) 2012-2022 Intel Corporation
 * Copyright(c) 2024 Huawei Technologies
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file
 * @brief OCF core API
 */

#ifndef __OCF_CORE_H__
#define __OCF_CORE_H__

#include "ocf_volume.h"
#include "ocf_io.h"
#include "ocf_mngt.h"

struct ocf_core_info {
	/** Core size in cache line size unit */
	uint64_t core_size;

	/** Core size in bytes unit */
	uint64_t core_size_bytes;

	/** Number of blocks flushed in ongoing flush operation */
	uint32_t flushed;

	/** Number of blocks left to flush in ongoing flush operation */
	uint32_t dirty;

	/** How long core is dirty in seconds unit */
	uint64_t dirty_for;

	/** Sequential cutoff threshold (in bytes) */
	uint32_t seq_cutoff_threshold;

	/** Sequential cutoff policy */
	ocf_seq_cutoff_policy seq_cutoff_policy;
};

/**
 * @brief Get OCF core by name
 *
 * @param[in] cache OCF cache
 * @param[in] name Core name
 * @param[in] name_len Core name length
 * @param[out] core OCF core handle
 *
 * @retval 0 Get cache successfully
 * @retval -OCF_ERR_CORE_NOT_EXIST Core with given name doesn't exist
 */
int ocf_core_get_by_name(ocf_cache_t cache, const char *name, size_t name_len,
		ocf_core_t *core);

/**
 * @brief Obtain cache object from core
 *
 * @param[in] core Core object
 *
 * @retval Cache object
 */
ocf_cache_t ocf_core_get_cache(ocf_core_t core);

/**
 * @brief Obtain volume associated with core
 *
 * @param[in] core Core object
 *
 * @retval Volume
 */
ocf_volume_t ocf_core_get_volume(ocf_core_t core);

/**
 * @brief Obtain volume of the core
 *
 * @param[in] core Core object
 *
 * @retval Front volume
 */
ocf_volume_t ocf_core_get_front_volume(ocf_core_t core);

/**
 * @brief Get UUID of volume associated with core
 *
 * @param[in] core Core object
 *
 * @retval Volume UUID
 */
static inline const struct ocf_volume_uuid *ocf_core_get_uuid(ocf_core_t core)
{
	return ocf_volume_get_uuid(ocf_core_get_volume(core));
}

/**
 * @brief Get sequential cutoff threshold of given core object
 *
 * @param[in] core Core object
 *
 * @retval Sequential cutoff threshold [B]
 */
uint32_t ocf_core_get_seq_cutoff_threshold(ocf_core_t core);

/**
 * @brief Get sequential cutoff policy of given core object
 *
 * @param[in] core Core object
 *
 * @retval Sequential cutoff policy
 */
ocf_seq_cutoff_policy ocf_core_get_seq_cutoff_policy(ocf_core_t core);

/**
 * @brief Get sequence detector stream promotion request count
 *
 * @param[in] core Core object
 *
 * @retval Sequence detector stream promotion request count
 */
uint32_t ocf_core_get_seq_detect_promotion_count(ocf_core_t core);

/**
 * @brief Get sequence detector stream promotion threshold (in bytes)
 *
 * @param[in] core Core object
 *
 * @retval Sequence detector stream promotion threshold [B]
 */
uint32_t ocf_core_get_seq_detect_promotion_threshold(ocf_core_t core);

/**
 * @brief Get name of given core object
 *
 * @param[in] core Core object
 *
 * @retval Core name
 */
const char *ocf_core_get_name(ocf_core_t core);

/**
 * @brief Get core state
 *
 * @param[in] core Core object
 *
 * @retval Core state
 */
ocf_core_state_t ocf_core_get_state(ocf_core_t core);

/**
 * @brief Submit ocf_io
 *
 * @param[in] io IO to be submitted
 */
static inline void ocf_core_submit_io(ocf_io_t io)
{
	ocf_volume_submit_io(io);
}

/**
 * @brief Submit ocf_io with flush command
 *
 * @param[in] io IO to be submitted
 */
static inline void ocf_core_submit_flush(ocf_io_t io)
{
	ocf_volume_submit_flush(io);
}

/**
 * @brief Submit ocf_io with discard command
 *
 * @param[in] io IO to be submitted
 */
static inline void ocf_core_submit_discard(ocf_io_t io)
{
	ocf_volume_submit_discard(io);
}

/**
 * @brief Get first core of given cache
 *
 * @param[in] cache OCF cache instance
 * @param[in] only_opened Get only opened core
 *
 * @retval First core of the cache, or NULL if there are no matching cores
 */
ocf_core_t ocf_core_get_first(ocf_cache_t cache, bool only_opened);

/**
 * @brief Get next core of given cache
 *
 * @param[in] core Current core
 * @param[in] only_opened Get only opened core
 *
 * @retval Next core of the cache, or NULL if there are no more matching cores
 */
ocf_core_t ocf_core_get_next(ocf_core_t core, bool only_opened);

/**
 * @brief Iterate over all cores of given cache
 *
 * @param[out] _core Loop cursor of type ocf_core_t
 * @param[in] _cache OCF cache instance
 * @param[in] _only_opened Iterate over opened cores only
 */
#define ocf_core_for_each(_core, _cache, _only_opened) \
	for (_core = ocf_core_get_first(_cache, _only_opened); _core; \
			_core = ocf_core_get_next(_core, _only_opened))

/**
 * @brief Get info of given core object
 *
 * @param[in] core Core object
 * @param[out] info Core info structure
 *
 * @retval 0 Success
 * @retval Non-zero Fail
 */
int ocf_core_get_info(ocf_core_t core, struct ocf_core_info *info);

/**
 * @brief Set core private data
 *
 * @param[in] core Core object
 * @param[in] priv Private data
 */
void ocf_core_set_priv(ocf_core_t core, void *priv);

/**
 * @brief Get core private data
 *
 * @param[in] core Core object
 *
 * @retval Private data
 */
void *ocf_core_get_priv(ocf_core_t core);

/**
 * @brief Completion of a core checkpoint request
 *
 * @param[in] core Core
 * @param[in] priv Private data of the request
 * @param[in] error 0 when all the data written to the core before the request
 *		was issued is on the core volume, error code otherwise
 */
typedef void (*ocf_core_checkpoint_end_t)(ocf_core_t core, void *priv,
		int error);

#define OCF_CHECKPOINT_DURATION_MAX (24 * 60 * 60)

/**
 * @brief Make the data written to the core so far durable on the core volume
 *
 * Run background flush of data that was dirty at the moment of the call.
 * The operation runs adaptively over given period of time, maintaining
 * constant throughput to the core device. Unlike a management flush, it does
 * not prevent a new dirty data.
 *
 * There is one checkpoint per core. A new request while one is in progress
 * takes a new checkpoint that replaces it - all its requests complete when
 * the new one is flushed.
 *
 * The checkpoint is independent of management flush or cleaning policy.
 *
 * @param[in] core Core
 * @param[in] duration Target duration of the flush in seconds
 *		<0-OCF_CHECKPOINT_DURATION_MAX>, 0 to flush as fast as possible
 * @param[in] cmpl Completion callback, called exactly once if the request
 *		is started
 * @param[in] priv Private data of the completion callback
 *
 * @retval 0 Checkpoint started
 * @retval Non-zero Checkpoint not started
 */
int ocf_core_checkpoint(ocf_core_t core, uint32_t duration,
		ocf_core_checkpoint_end_t cmpl, void *priv);

#endif /* __OCF_CORE_H__ */
