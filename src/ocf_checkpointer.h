/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __OCF_CHECKPOINTER_H__
#define __OCF_CHECKPOINTER_H__

#include "ocf/ocf.h"
#include "ocf_env.h"
#include "ocf_timer.h"
#include "utils/utils_generator.h"

struct flush_data;

/* Pacing of the flush, see ocf_checkpointer.c */
struct ocf_checkpoint_pace {
	uint64_t start;
	uint64_t deadline;
	uint32_t lines;

	uint32_t portion_max;

	/*
	 * regulator: portion size in 1/1024 lines, smoothed load in 1/1024,
	 * smoothed time of flushing a line in ticks
	 */
	uint64_t depth;
	int64_t duty;
	uint64_t line_time;

	/* planned start of the next portion, in ticks from the start */
	uint64_t planned;
};

/*
 * Checkpoint of a core: taken and flushed in steps on the management queue,
 * started by its event of the cache timer when due. The flags, the requests
 * and the deadlines are protected by the lock; the rest belongs to the steps,
 * at most one at a time.
 */
struct ocf_core_checkpoint_state {
	env_spinlock lock;
	struct list_head waiters;
	bool requested;
	bool marking;
	bool active;
	bool stopped;
	/* planned end of the flush in ticks, 0 - as fast as possible */
	uint64_t deadline;
	uint64_t next_deadline;

	ocf_cache_line_t mark_bucket;
	uint32_t left;
	/* first error of the pass, reported once it ends */
	int error;

	ocf_checkpoint_order order;
	uint32_t buckets;
	uint32_t span;
	struct ocf_generator_bisect_state span_order;
	ocf_cache_line_t bucket;
	ocf_cache_line_t span_end;
	uint32_t swept;

	/* portion in flight */
	struct flush_data *data;
	uint32_t count;
	uint64_t ticks;

	uint32_t portion;
	bool paced;
	struct ocf_checkpoint_pace pace;

	struct ocf_timer_event event;
	bool stepping;
	struct ocf_request *req;
};

int ocf_checkpointer_init(ocf_cache_t cache);

void ocf_checkpointer_deinit(ocf_cache_t cache);

void ocf_core_checkpoint_abort(ocf_core_t core);

#endif /* __OCF_CHECKPOINTER_H__ */
