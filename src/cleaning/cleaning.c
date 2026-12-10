/*
 * Copyright(c) 2012-2021 Intel Corporation
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cleaning.h"
#include "alru.h"
#include "nop.h"
#include "acp.h"
#include "../ocf_priv.h"
#include "../ocf_cache_priv.h"
#include "../ocf_ctx_priv.h"
#include "../mngt/ocf_mngt_common.h"
#include "../metadata/metadata.h"
#include "../ocf_queue_priv.h"
#include "cleaning_ops.h"

static void ocf_cleaner_run(struct ocf_timer_event *event);

void ocf_start_cleaner(ocf_cache_t cache)
{
	ocf_timer_event_init(&cache->timer, &cache->cleaner.event,
			ocf_cleaner_run);
	ocf_timer_event_set(&cache->cleaner.event, 0);
}

void ocf_kick_cleaner(ocf_cache_t cache)
{
	ocf_timer_event_set(&cache->cleaner.event, 0);
}

static int _ocf_cleaner_run_check_dirty_inactive(ocf_cache_t cache)
{
	ocf_core_t core;
	ocf_core_id_t core_id;

	if (!env_bit_test(ocf_cache_state_incomplete, &cache->cache_state))
		return 0;

	for_each_core(cache, core, core_id) {
		if (core->opened && ocf_mngt_core_is_dirty(core)) {
			return 0;
		}
	}

	return 1;
}

static void ocf_cleaner_run_complete(ocf_cleaner_t cleaner, uint32_t interval)
{
	ocf_cache_t cache = container_of(cleaner, struct ocf_cache, cleaner);

	/* Under the management lock: a stop of the timer comes after it */
	ocf_timer_event_set(&cleaner->event, interval);
	ocf_queue_put(cleaner->io_queue);
	ocf_mngt_cache_unlock(cache);
}

static void ocf_cleaner_run(struct ocf_timer_event *event)
{
	ocf_cleaner_t cleaner = container_of(event, struct ocf_cleaner, event);
	ocf_cache_t cache = container_of(cleaner, struct ocf_cache, cleaner);

	/* Do not involve cleaning when cache is not running
	 * (error, etc.).
	 */
	if (!env_bit_test(ocf_cache_state_running, &cache->cache_state) ||
			ocf_mngt_cache_is_locked(cache)) {
		ocf_timer_event_set(&cleaner->event, SLEEP_TIME_MS);
		return;
	}

	if (ocf_cache_is_standby(cache)) {
		ocf_timer_event_set(&cleaner->event, SLEEP_TIME_MS);
		return;
	}

	/* Sleep in case there is management operation in progress. */
	if (ocf_mngt_cache_trylock(cache)) {
		ocf_timer_event_set(&cleaner->event, SLEEP_TIME_MS);
		return;
	}

	if (_ocf_cleaner_run_check_dirty_inactive(cache)) {
		ocf_mngt_cache_unlock(cache);
		ocf_timer_event_set(&cleaner->event, SLEEP_TIME_MS);
		return;
	}

	ocf_queue_get(cache->mngt_queue);
	cleaner->io_queue = cache->mngt_queue;

	ocf_cleaning_perform_cleaning(cache, ocf_cleaner_run_complete);
}
