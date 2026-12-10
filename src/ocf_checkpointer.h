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

/* Checkpoint state of a core, protected by the checkpointer lock */
struct ocf_core_checkpoint_state {
	/* requests waiting for the checkpoint */
	struct list_head waiters;
	/* a new checkpoint is to be taken */
	bool requested;
	/* being marked by the marking pass in progress */
	bool marking;
	/* marked, being flushed */
	bool active;
	/* a core marked without a reference in a step of the marking pass */
	bool mark_skipped;
	/* the step in progress holds a reference to the core */
	bool held;
	/* planned end of the flush in ticks, 0 - as fast as possible */
	uint64_t deadline;
	uint64_t next_deadline;
	/* lines marked by the last marking pass */
	uint32_t marked;
	/* marked lines not flushed yet, for the pacing */
	env_atomic left;
	/* sweep position when a marked line of the core was last found */
	uint64_t last_seen;
};

/* Pacing of the flush, see ocf_checkpointer.c */
struct ocf_checkpoint_pace {
	/*
	 * schedule: start and deadline in ticks (0 - as fast as possible),
	 * lines to flush
	 */
	uint64_t start;
	uint64_t deadline;
	uint32_t lines;

	/* lines in the next portion, and its bounds */
	uint32_t portion;
	uint32_t portion_min;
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
 * Checkpointer of a cache: takes and flushes the checkpoints of its cores in
 * steps on the management queue, started by the timer of the cache when due
 */
struct ocf_checkpointer {
	env_spinlock lock;

	/* some core has a checkpoint to take or to flush */
	env_atomic pending;
	/* some core has a new checkpoint to take */
	env_atomic requested;

	/* marking pass in progress, next bucket to mark */
	bool marking;
	ocf_cache_line_t mark_bucket;

	/*
	 * sweep: the hash table size and the span length it is set up for,
	 * the order of the spans, the next bucket and the end of its span, the
	 * number of buckets swept so far
	 */
	uint32_t buckets;
	uint32_t span;
	struct ocf_generator_bisect_state span_order;
	ocf_cache_line_t bucket;
	ocf_cache_line_t span_end;
	uint64_t pos;

	/* portion in flight */
	struct flush_data *data;
	uint32_t count;
	uint64_t ticks;

	/* starts the next step when it is due */
	struct ocf_timer_event event;
	/* a step is in progress, at most one at a time */
	bool stepping;
	/* the steps in a row on the management queue */
	struct ocf_request *req;

	struct ocf_checkpoint_pace pace;
};

int ocf_checkpointer_init(ocf_cache_t cache);

void ocf_checkpointer_deinit(ocf_cache_t cache);

/*
 * Abort the checkpoint of a core leaving the cache (removal, detach, stop) and
 * complete its requests - successfully if nothing of the core is dirty any
 * more; called with the cache management lock held, after the core reference
 * count was frozen and drained for a removal or a detach
 */
void ocf_core_checkpoint_abort(ocf_core_t core);

#endif /* __OCF_CHECKPOINTER_H__ */
