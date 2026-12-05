/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf/ocf.h"
#include "ocf_env_refcnt.h"
#include "ocf_priv.h"
#include "ocf_cache_priv.h"
#include "ocf_core_priv.h"
#include "ocf_checkpointer.h"
#include "ocf_queue_priv.h"
#include "ocf_request.h"
#include "metadata/metadata.h"
#include "utils/utils_cleaner.h"
#include "utils/utils_generator.h"
#include "concurrency/ocf_metadata_concurrency.h"

#define OCF_CHECKPOINT_PORTION_MIN (4 * MiB / ocf_line_size(cache))
#define OCF_CHECKPOINT_PORTION_MAX (100 * MiB / ocf_line_size(cache))

/* Hash buckets marked or swept in one step */
#define OCF_CHECKPOINT_STEP_BUCKETS (1 << 20)
#define OCF_CHECKPOINT_RESCHED_BUCKETS 131072

/* Spans of consecutive core lines of the spread order */
#define OCF_CHECKPOINT_SPAN_BYTES (64 * KiB)

/* Time to the next step when the checkpoint cannot proceed */
#define OCF_CHECKPOINT_RETRY_MS 1000

/*
 * Load (the share of the time due to a portion it used) the depth is
 * regulated to, in 1/1024
 */
#define OCF_CHECKPOINT_PACE_DUTY 614
#define OCF_CHECKPOINT_PACE_DUTY_DEADBAND 102

/* The load is smoothed over about this many portions */
#define OCF_CHECKPOINT_PACE_DUTY_AVG 16

/* Largest change of the depth per portion, in 1/1024 */
#define OCF_CHECKPOINT_PACE_STEP_MAX 154

/* A request waiting for the checkpoint of its core */
struct ocf_core_checkpoint_waiter {
	struct list_head list;
	ocf_core_t core;
	ocf_core_checkpoint_end_t cmpl;
	void *priv;
	int error;
};

static void _ocf_checkpoint_init_core(ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;

	INIT_LIST_HEAD(&state->waiters);
	state->requested = false;
	state->marking = false;
	state->active = false;
	env_atomic_set(&state->left, 0);
}

/* Call the completions of the requests on the list, outside of the lock */
static void _ocf_checkpoint_complete(struct list_head *list)
{
	struct ocf_core_checkpoint_waiter *waiter, *tmp;

	list_for_each_entry_safe(waiter, tmp, list, list) {
		list_del(&waiter->list);
		waiter->cmpl(waiter->core, waiter->priv, waiter->error);
		env_free(waiter);
	}
}

/*
 * Under the checkpointer lock: end the checkpoint of the core, moving its
 * requests to the list with the result
 */
static void _ocf_checkpoint_take_waiters(
		struct ocf_core_checkpoint_state *state,
		struct list_head *list, int error)
{
	struct ocf_core_checkpoint_waiter *waiter, *tmp;

	list_for_each_entry_safe(waiter, tmp, &state->waiters, list) {
		waiter->error = error;
		list_del(&waiter->list);
		list_add_tail(&waiter->list, list);
	}

	state->requested = false;
	state->marking = false;
	state->active = false;
	env_atomic_set(&state->left, 0);
}

/*
 * Pacing of the checkpoint flush:
 * - the interval: the next portion is started so that it completes when its
 *   last cache line is due, by the smoothed time a portion takes per cache
 *   line; time lost is made up by not waiting, at the current depth
 * - the depth (portion size) follows the smoothed load - the time from the
 *   planned start of a portion to its completion relative to the time the
 *   portion is entitled to - in limited steps
 * The lines are due evenly over the target share of the time to the deadline,
 * the rest is a reserve. Without a deadline the portions are sized to about a
 * second of flushing each, without waiting between them.
 */

static void _ocf_checkpoint_pace_init(struct ocf_checkpoint_pace *pace)
{
	pace->deadline = 0;
	pace->lines = 0;
	pace->portion = 1;
	pace->depth = 1024;
	pace->duty = OCF_CHECKPOINT_PACE_DUTY;
	pace->line_time = 0;
	pace->planned = 0;
}

/*
 * A new schedule from now: lines to flush by the deadline (0 - as fast as
 * possible), in portions within the bounds
 */
static void _ocf_checkpoint_pace_start(struct ocf_checkpoint_pace *pace,
		uint64_t now, uint64_t deadline, uint32_t lines,
		uint32_t portion_min, uint32_t portion_max)
{
	pace->start = now;
	pace->deadline = deadline > now ? deadline : 0;
	pace->lines = lines;
	pace->portion_min = portion_min;
	pace->portion_max = portion_max;
	pace->planned = 0;

	if (pace->deadline)
		pace->portion = OCF_MAX(pace->depth / 1024, 1ULL);
	else
		pace->portion = portion_min;
}

/*
 * A portion of count lines flushed in busy ticks completed at now, with left
 * lines of the schedule still to flush: size and plan the next portion
 */
static void _ocf_checkpoint_pace_portion_done(struct ocf_checkpoint_pace *pace,
		uint64_t now, uint32_t count, uint64_t busy, uint32_t left,
		uint32_t target)
{
	uint64_t elapsed = now - pace->start;
	uint64_t portion, done, planned_line_time, slot, used, due, lead;
	int64_t load, err, step;

	if (!pace->deadline || !pace->lines) {
		portion = (uint64_t)pace->portion * env_secs_to_ticks(1) /
				OCF_MAX(busy, 1ULL);
		portion = OCF_MIN(portion, (uint64_t)pace->portion_max);
		pace->portion = OCF_MAX(portion, (uint64_t)pace->portion_min);
		pace->planned = 0;
		return;
	}

	done = pace->lines - OCF_MIN(pace->lines, left);
	/* In 1/1024 ticks */
	planned_line_time = (pace->deadline - pace->start) / 100 * target *
			1024 / pace->lines;
	slot = OCF_MAX(planned_line_time * count / 1024, 1ULL);

	if (pace->line_time) {
		pace->line_time += ((int64_t)(busy / count) -
				(int64_t)pace->line_time) /
				OCF_CHECKPOINT_PACE_DUTY_AVG;
	} else {
		pace->line_time = busy / count;
	}

	/* From the planned start to the completion, late start included */
	used = elapsed > pace->planned ? elapsed - pace->planned : 0;
	load = OCF_MIN(used * 1024 / slot, 2048ULL);

	pace->duty += (load - pace->duty) / OCF_CHECKPOINT_PACE_DUTY_AVG;

	/*
	 * The smoothed load lags behind; the current one gates the direction,
	 * so that the depth does not keep growing once the flush has caught
	 * up, nor keep shrinking once it falls behind
	 */
	err = pace->duty - OCF_CHECKPOINT_PACE_DUTY;
	if ((err > OCF_CHECKPOINT_PACE_DUTY_DEADBAND &&
				load > OCF_CHECKPOINT_PACE_DUTY) ||
			(err < -OCF_CHECKPOINT_PACE_DUTY_DEADBAND &&
				load < OCF_CHECKPOINT_PACE_DUTY)) {
		step = OCF_MIN(OCF_MAX(err / 2,
				(int64_t)-OCF_CHECKPOINT_PACE_STEP_MAX),
				(int64_t)OCF_CHECKPOINT_PACE_STEP_MAX);
		pace->depth = pace->depth * (1024 + step) / 1024;
		pace->depth = OCF_MIN(pace->depth,
				(uint64_t)pace->portion_max * 1024);
		pace->depth = OCF_MAX(pace->depth, 1024ULL);
	}

	pace->portion = pace->depth / 1024;

	/*
	 * Start the next portion so that it completes when its last line is
	 * due
	 */
	due = planned_line_time *
			OCF_MIN(done + pace->portion, (uint64_t)pace->lines) /
			1024;
	lead = pace->line_time * pace->portion;
	pace->planned = due > lead ? due - lead : 0;
}

/* Time in ms from now until the next portion is due, 0 - now */
static uint32_t _ocf_checkpoint_pace_due_in(struct ocf_checkpoint_pace *pace,
		uint64_t now)
{
	uint64_t elapsed = now - pace->start;

	if (!pace->deadline || elapsed >= pace->planned)
		return 0;

	return env_ticks_to_msecs(pace->planned - elapsed);
}

/* Lines of the checkpoints being flushed still to flush */
static uint32_t _ocf_checkpoint_left(ocf_cache_t cache)
{
	ocf_core_t core;
	ocf_core_id_t core_id;
	uint64_t left = 0;
	int l;

	for_each_core(cache, core, core_id) {
		if (!core->checkpoint.active)
			continue;
		l = env_atomic_read(&core->checkpoint.left);
		left += OCF_MAX(l, 0);
	}

	return OCF_MIN(left, (uint64_t)UINT_MAX);
}

/*
 * The earliest deadline of the checkpoints being flushed, 0 - as fast as
 * possible
 */
static uint64_t _ocf_checkpoint_deadline(ocf_cache_t cache)
{
	ocf_core_t core;
	ocf_core_id_t core_id;
	uint64_t deadline = 0;

	for_each_core(cache, core, core_id) {
		if (!core->checkpoint.active)
			continue;
		if (!core->checkpoint.deadline)
			return 0;
		if (!deadline || core->checkpoint.deadline < deadline)
			deadline = core->checkpoint.deadline;
	}

	return deadline;
}

/* Time in ms until the next portion is due, 0 - now */
static uint32_t _ocf_checkpoint_portion_due_in(ocf_cache_t cache)
{
	if (!_ocf_checkpoint_left(cache))
		return 0;

	return _ocf_checkpoint_pace_due_in(&cache->checkpointer.pace,
			env_get_tick_count());
}

/* Time in ms until the next step is due, 0 - now */
static uint32_t _ocf_checkpoint_due_in(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;

	if (!env_atomic_read(&checkpointer->pending))
		return OCF_TIMER_NEVER;

	if (env_atomic_read(&checkpointer->requested) || checkpointer->marking)
		return 0;

	return _ocf_checkpoint_portion_due_in(cache);
}

/*
 * Complete the checkpoints of the cores the sweep has gone a full round
 * without finding a marked line of; no portion is in flight. A core with a
 * new request waits for the next marking pass.
 */
static void _ocf_checkpoint_check_done(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	uint64_t buckets = ocf_metadata_hash_entries(&cache->metadata);
	struct ocf_core_checkpoint_state *state;
	struct list_head list;
	ocf_core_t core;
	ocf_core_id_t core_id;
	unsigned long flags;

	INIT_LIST_HEAD(&list);

	env_spinlock_lock_irqsave(&checkpointer->lock, flags);
	for_each_core(cache, core, core_id) {
		state = &core->checkpoint;
		if (!state->active || state->requested)
			continue;
		if (checkpointer->pos - state->last_seen < buckets)
			continue;

		_ocf_checkpoint_take_waiters(state, &list, 0);
	}
	env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);

	_ocf_checkpoint_complete(&list);
}

/*
 * Fail the checkpoints of the cores with lines in the failed portion: its
 * lines are no longer marked
 */
static void _ocf_checkpoint_fail(ocf_cache_t cache, int error)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	struct ocf_core_checkpoint_state *state;
	struct list_head list;
	unsigned long flags;
	uint32_t i;

	INIT_LIST_HEAD(&list);

	env_spinlock_lock_irqsave(&checkpointer->lock, flags);
	for (i = 0; i < checkpointer->count; i++) {
		state = &ocf_cache_get_core(cache,
				checkpointer->data[i].core_id)->checkpoint;
		if (state->active)
			_ocf_checkpoint_take_waiters(state, &list, error);
	}
	env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);

	_ocf_checkpoint_complete(&list);
}

/* Take the references of the cores the step works on */
static void _ocf_checkpoint_hold_cores(ocf_cache_t cache)
{
	struct ocf_core_checkpoint_state *state;
	ocf_core_t core;
	ocf_core_id_t core_id;

	for_each_core(cache, core, core_id) {
		state = &core->checkpoint;
		state->held = (state->marking || state->active) &&
				env_refcnt_inc(&core->refcnt);
	}
}

/*
 * The step, holding a metadata reference, is over: the next one is due in
 * interval, at once if a checkpoint was requested meanwhile. One due at once
 * goes on the management queue with a reference of its own - none while a stop
 * or a detach of the cache drains them; the rest is left to the timer. Under
 * the lock, which a request takes to see whether a step is in progress.
 */
static void _ocf_checkpoint_step_done(ocf_cache_t cache, uint32_t interval)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	struct ocf_request *req;
	unsigned long flags;

	env_spinlock_lock_irqsave(&checkpointer->lock, flags);
	if (env_atomic_read(&checkpointer->requested))
		interval = 0;
	req = checkpointer->req;
	if (!interval && req && env_refcnt_inc(&cache->refcnt.metadata)) {
		env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);
		ocf_queue_push_req(req, 0);
		env_refcnt_dec(&cache->refcnt.metadata);
		return;
	}
	if (!interval)
		interval = OCF_CHECKPOINT_RETRY_MS;
	checkpointer->req = NULL;
	checkpointer->stepping = false;
	ocf_timer_event_set(&checkpointer->event, interval);
	env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);

	/*
	 * Before the reference is released: a stop of the timer comes after
	 * the drain of the references
	 */
	if (req)
		ocf_req_put(req);
	env_refcnt_dec(&cache->refcnt.metadata);
}

/* End the step: release the references and complete it */
static void _ocf_checkpoint_step_end(ocf_cache_t cache, uint32_t interval)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	struct ocf_core_checkpoint_state *state;
	ocf_core_t core;
	ocf_core_id_t core_id;

	for_each_core(cache, core, core_id) {
		state = &core->checkpoint;
		if (state->held) {
			state->held = false;
			env_refcnt_dec(&core->refcnt);
		} else if (state->active) {
			/*
			 * Not swept in this step - a full round is needed
			 * after it
			 */
			state->last_seen = checkpointer->pos;
		}
	}

	_ocf_checkpoint_step_done(cache, interval);
}

static void _ocf_checkpoint_mark_step(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	ocf_cache_line_t terminator =
			ocf_metadata_terminator_line(&cache->metadata);
	uint64_t buckets = ocf_metadata_hash_entries(&cache->metadata);
	struct ocf_core_checkpoint_state *state;
	struct list_head list;
	ocf_cache_line_t line, bucket, end;
	ocf_core_id_t core_id;
	uint64_t core_line;
	unsigned lock_idx;
	unsigned long flags;
	ocf_core_t core;
	uint32_t step = 0;
	bool mark;

	for_each_core(cache, core, core_id) {
		if (core->checkpoint.marking && !core->checkpoint.held)
			core->checkpoint.mark_skipped = true;
	}

	bucket = checkpointer->mark_bucket;
	end = OCF_MIN(buckets, (uint64_t)bucket + OCF_CHECKPOINT_STEP_BUCKETS);

	for (; bucket < end; bucket++) {
		OCF_COND_RESCHED(step, OCF_CHECKPOINT_RESCHED_BUCKETS);

		lock_idx = ocf_metadata_concurrency_next_idx(cache->mngt_queue);
		ocf_hb_id_prot_lock_rd(&cache->metadata_lock, lock_idx, bucket);

		line = ocf_metadata_get_hash(cache, bucket);
		while (line != terminator) {
			ocf_metadata_get_core_info(cache, line, &core_id,
					&core_line);
			state = &ocf_cache_get_core(cache, core_id)->checkpoint;

			if (state->marking && state->held) {
				mark = metadata_test_valid_any(cache, line) &&
					metadata_test_dirty(cache, line);
				if (ocf_metadata_test_checkpoint(cache, line) !=
						mark) {
					ocf_metadata_set_checkpoint(cache, line,
							mark);
				}
				if (mark)
					env_atomic_inc(&state->left);
			}

			line = ocf_metadata_get_collision_next(cache, line);
		}

		ocf_hb_id_prot_unlock_rd(&cache->metadata_lock, lock_idx,
				bucket);
	}

	checkpointer->mark_bucket = end;
	if (end < buckets)
		return;

	/* The pass is complete; a core with nothing marked is done */
	INIT_LIST_HEAD(&list);

	env_spinlock_lock_irqsave(&checkpointer->lock, flags);
	checkpointer->marking = false;
	for_each_core(cache, core, core_id) {
		state = &core->checkpoint;
		if (!state->marking)
			continue;

		state->marking = false;

		/*
		 * Marked only in part - the core is being removed, which
		 * completes its requests; mark it again if it is not
		 */
		if (state->mark_skipped) {
			state->mark_skipped = false;
			state->requested = !list_empty(&state->waiters);
			continue;
		}

		state->marked = env_atomic_read(&state->left);
		state->last_seen = checkpointer->pos;
		state->active = !list_empty(&state->waiters);

		if (state->active && !state->marked && !state->requested)
			_ocf_checkpoint_take_waiters(state, &list, 0);
	}
	_ocf_checkpoint_pace_start(&checkpointer->pace, env_get_tick_count(),
			_ocf_checkpoint_deadline(cache),
			_ocf_checkpoint_left(cache),
			OCF_CHECKPOINT_PORTION_MIN, OCF_CHECKPOINT_PORTION_MAX);
	env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);

	_ocf_checkpoint_complete(&list);
}

static void _ocf_checkpoint_sweep_init(ocf_cache_t cache, uint32_t buckets,
		uint32_t span)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	ocf_core_t core;
	ocf_core_id_t core_id;

	ENV_BUG_ON(ocf_generator_bisect_init(&checkpointer->span_order,
			OCF_DIV_ROUND_UP(buckets, span), 0));
	checkpointer->buckets = buckets;
	checkpointer->span = span;
	checkpointer->bucket = 0;
	checkpointer->span_end = 0;

	/* The buckets swept before are not a part of the new round */
	for_each_core(cache, core, core_id) {
		if (core->checkpoint.active)
			core->checkpoint.last_seen = checkpointer->pos;
	}
}

static uint32_t _ocf_checkpoint_span_len(ocf_cache_t cache, uint32_t buckets)
{
	switch (cache->conf_meta->checkpoint_order) {
	case ocf_checkpoint_order_spread:
		return OCF_MAX(OCF_CHECKPOINT_SPAN_BYTES / ocf_line_size(cache),
				1ULL);
	default:
		return buckets;
	}
}

static void _ocf_checkpoint_next_span(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;

	checkpointer->bucket = ocf_generator_bisect_next(
			&checkpointer->span_order) * checkpointer->span;
	checkpointer->span_end = OCF_MIN(checkpointer->bucket +
			checkpointer->span, checkpointer->buckets);
}

static void _ocf_checkpoint_collect(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	ocf_cache_line_t terminator =
			ocf_metadata_terminator_line(&cache->metadata);
	uint64_t buckets = ocf_metadata_hash_entries(&cache->metadata);
	struct ocf_core_checkpoint_state *state;
	ocf_cache_line_t line, next;
	ocf_core_id_t core_id;
	uint64_t core_line;
	uint32_t scanned = 0, bucket_start, i, max = checkpointer->pace.portion;
	uint32_t span = _ocf_checkpoint_span_len(cache, buckets);
	struct flush_data *entry;
	unsigned lock_idx;
	bool bucket_done;

	checkpointer->count = 0;

	/* The first sweep, the cache was reattached or the order changed */
	if (checkpointer->buckets != buckets || checkpointer->span != span)
		_ocf_checkpoint_sweep_init(cache, buckets, span);

	while (checkpointer->count < max &&
			scanned < OCF_CHECKPOINT_STEP_BUCKETS) {
		if (checkpointer->bucket == checkpointer->span_end)
			_ocf_checkpoint_next_span(cache);

		bucket_start = checkpointer->count;

		lock_idx = ocf_metadata_concurrency_next_idx(cache->mngt_queue);
		ocf_hb_id_prot_lock_rd(&cache->metadata_lock, lock_idx,
				checkpointer->bucket);

		bucket_done = true;
		next = ocf_metadata_get_hash(cache, checkpointer->bucket);
		while (next != terminator) {
			line = next;
			next = ocf_metadata_get_collision_next(cache, line);

			if (!ocf_metadata_test_checkpoint(cache, line))
				continue;

			ocf_metadata_get_core_info(cache, line, &core_id,
					&core_line);
			state = &ocf_cache_get_core(cache, core_id)->checkpoint;

			if (!state->active) {
				/* Left from an earlier checkpoint */
				ocf_metadata_set_checkpoint(cache, line, false);
				continue;
			}

			/* Being removed */
			if (!state->held)
				continue;

			state->last_seen = checkpointer->pos;

			if (!metadata_test_valid_any(cache, line) ||
					!metadata_test_dirty(cache, line)) {
				/* Cleaned otherwise meanwhile */
				ocf_metadata_set_checkpoint(cache, line, false);
				env_atomic_dec(&state->left);
				continue;
			}

			if (checkpointer->count == max) {
				bucket_done = false;
				break;
			}

			entry = &checkpointer->data[checkpointer->count++];
			entry->cache_line = line;
			entry->core_line = core_line;
			entry->core_id = core_id;
		}

		if (!bucket_done && bucket_start > 0) {
			/* Leave the whole bucket for the next portion */
			checkpointer->count = bucket_start;
		} else {
			for (i = bucket_start; i < checkpointer->count; i++) {
				entry = &checkpointer->data[i];
				line = entry->cache_line;
				state = &ocf_cache_get_core(cache,
						entry->core_id)->checkpoint;
				ocf_metadata_set_checkpoint(cache, line, false);
				env_atomic_dec(&state->left);
			}
		}

		ocf_hb_id_prot_unlock_rd(&cache->metadata_lock, lock_idx,
				checkpointer->bucket);

		if (!bucket_done)
			break;

		checkpointer->bucket++;
		checkpointer->pos++;

		if (++scanned % OCF_CHECKPOINT_RESCHED_BUCKETS == 0)
			env_cond_resched();
	}
}

static void _ocf_checkpoint_portion_end(void *priv, int error)
{
	ocf_cache_t cache = priv;
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	uint64_t busy;

	busy = env_get_tick_count() - checkpointer->ticks;

	if (error) {
		ocf_cache_log(cache, log_err, "Checkpoint flush failed: %d\n",
				error);
		_ocf_checkpoint_fail(cache, error);
	} else {
		_ocf_checkpoint_pace_portion_done(&checkpointer->pace,
				env_get_tick_count(), checkpointer->count,
				busy, _ocf_checkpoint_left(cache),
				cache->conf_meta->checkpoint_target);
		_ocf_checkpoint_check_done(cache);
	}

	_ocf_checkpoint_step_end(cache, _ocf_checkpoint_due_in(cache));
}

static void _ocf_checkpoint_sweep_step(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	struct ocf_cleaner_attribs attribs = {
		.lock_cacheline = true,
		.cmpl_context = cache,
		.cmpl_fn = _ocf_checkpoint_portion_end,
		.io_queue = cache->mngt_queue,
	};

	if (_ocf_checkpoint_portion_due_in(cache)) {
		_ocf_checkpoint_step_end(cache, _ocf_checkpoint_due_in(cache));
		return;
	}

	_ocf_checkpoint_collect(cache);

	if (!checkpointer->count) {
		_ocf_checkpoint_check_done(cache);
		_ocf_checkpoint_step_end(cache, _ocf_checkpoint_due_in(cache));
		return;
	}

	ocf_cleaner_sort_flush_data(checkpointer->data, checkpointer->count);

	checkpointer->ticks = env_get_tick_count();

	ocf_metadata_start_exclusive_access(&cache->metadata_lock);
	ocf_cleaner_do_flush_data_async(cache, checkpointer->data,
			checkpointer->count, &attribs);
	ocf_metadata_end_exclusive_access(&cache->metadata_lock);
}


/* A step of the flush, on the management queue */
static int _ocf_checkpoint_step(struct ocf_request *req)
{
	ocf_cache_t cache = req->cache;
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	struct ocf_core_checkpoint_state *state;
	ocf_core_t core;
	ocf_core_id_t core_id;
	unsigned long flags;
	bool marking, active = false;

	/* Not due yet */
	if (_ocf_checkpoint_due_in(cache)) {
		_ocf_checkpoint_step_done(cache, _ocf_checkpoint_due_in(cache));
		return 0;
	}

	env_spinlock_lock_irqsave(&checkpointer->lock, flags);
	if (!checkpointer->marking) {
		env_atomic_set(&checkpointer->requested, 0);
		for_each_core(cache, core, core_id) {
			state = &core->checkpoint;
			if (!state->requested)
				continue;

			state->requested = false;
			state->marking = true;
			state->deadline = state->next_deadline;
			env_atomic_set(&state->left, 0);
			checkpointer->marking = true;
		}
		if (checkpointer->marking)
			checkpointer->mark_bucket = 0;
	}
	marking = checkpointer->marking;
	for_each_core(cache, core, core_id)
		active |= core->checkpoint.active;
	if (!marking && !active)
		env_atomic_set(&checkpointer->pending, 0);
	env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);

	if (!marking && !active) {
		/* Done meanwhile */
		_ocf_checkpoint_step_done(cache, OCF_TIMER_NEVER);
		return 0;
	}

	_ocf_checkpoint_hold_cores(cache);

	if (!checkpointer->data) {
		checkpointer->data = env_vmalloc(sizeof(*checkpointer->data) *
				OCF_CHECKPOINT_PORTION_MAX);
		if (!checkpointer->data) {
			_ocf_checkpoint_step_end(cache,
					OCF_CHECKPOINT_RETRY_MS);
			return 0;
		}
	}

	if (marking) {
		_ocf_checkpoint_mark_step(cache);
		_ocf_checkpoint_step_end(cache, _ocf_checkpoint_due_in(cache));
		return 0;
	}

	_ocf_checkpoint_sweep_step(cache);

	return 0;
}

/*
 * Start a step on the management queue, unless one is in progress: a request
 * meanwhile makes it start the next one at its end
 */
static void _ocf_checkpoint_kick(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	unsigned long flags;

	env_spinlock_lock_irqsave(&checkpointer->lock, flags);
	if (checkpointer->stepping) {
		env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);
		return;
	}
	checkpointer->stepping = true;
	ocf_timer_event_set(&checkpointer->event, OCF_TIMER_NEVER);
	env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);

	/* A stop or a detach of the cache waits for the step to end */
	if (!env_refcnt_inc(&cache->refcnt.metadata)) {
		env_spinlock_lock_irqsave(&checkpointer->lock, flags);
		checkpointer->stepping = false;
		ocf_timer_event_set(&checkpointer->event,
				OCF_CHECKPOINT_RETRY_MS);
		env_spinlock_unlock_irqrestore(&checkpointer->lock, flags);
		return;
	}

	checkpointer->req = ocf_req_new_mngt(cache, cache->mngt_queue);
	if (!checkpointer->req) {
		_ocf_checkpoint_step_done(cache, OCF_CHECKPOINT_RETRY_MS);
		return;
	}

	checkpointer->req->info.internal = true;
	checkpointer->req->engine_handler = _ocf_checkpoint_step;

	ocf_queue_push_req(checkpointer->req, 0);
}

static void _ocf_checkpoint_timer(struct ocf_timer_event *event)
{
	_ocf_checkpoint_kick(container_of(event, struct ocf_cache,
			checkpointer.event));
}

int ocf_checkpointer_init(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;
	ocf_core_t core;
	ocf_core_id_t core_id;
	int result;

	result = env_spinlock_init(&checkpointer->lock);
	if (result)
		return result;

	env_atomic_set(&checkpointer->pending, 0);
	env_atomic_set(&checkpointer->requested, 0);
	checkpointer->marking = false;
	checkpointer->stepping = false;
	checkpointer->buckets = 0;
	checkpointer->pos = 0;
	checkpointer->data = NULL;
	checkpointer->req = NULL;
	_ocf_checkpoint_pace_init(&checkpointer->pace);

	for_each_core_all(cache, core, core_id)
		_ocf_checkpoint_init_core(core);

	ocf_timer_event_init(&cache->timer, &checkpointer->event,
			_ocf_checkpoint_timer);

	return 0;
}

void ocf_checkpointer_deinit(ocf_cache_t cache)
{
	struct ocf_checkpointer *checkpointer = &cache->checkpointer;

	env_vfree(checkpointer->data);
	checkpointer->data = NULL;
	env_spinlock_destroy(&checkpointer->lock);
}

void ocf_core_checkpoint_abort(ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	ocf_cache_t cache = ocf_core_get_cache(core);
	struct list_head list;
	unsigned long flags;
	int error;

	INIT_LIST_HEAD(&list);

	/* Whatever was dirty is on the core if nothing is dirty now */
	error = ocf_mngt_core_is_dirty(core) ? -OCF_ERR_CORE_NOT_AVAIL : 0;

	env_spinlock_lock_irqsave(&cache->checkpointer.lock, flags);
	_ocf_checkpoint_take_waiters(state, &list, error);
	env_spinlock_unlock_irqrestore(&cache->checkpointer.lock, flags);

	_ocf_checkpoint_complete(&list);
}

int ocf_core_checkpoint(ocf_core_t core, uint32_t duration,
		ocf_core_checkpoint_end_t cmpl, void *priv)
{
	struct ocf_core_checkpoint_state *state;
	struct ocf_core_checkpoint_waiter *waiter;
	ocf_cache_t cache;
	unsigned long flags;

	OCF_CHECK_NULL(core);
	OCF_CHECK_NULL(cmpl);

	if (duration > OCF_CHECKPOINT_DURATION_MAX)
		return -OCF_ERR_INVAL;

	cache = ocf_core_get_cache(core);
	state = &core->checkpoint;

	if (ocf_cache_is_standby(cache))
		return -OCF_ERR_CACHE_STANDBY;

	if (ocf_cache_is_detached(cache))
		return -OCF_ERR_CACHE_DETACHED;

	if (!ocf_cache_is_running(cache))
		return -OCF_ERR_CACHE_NOT_AVAIL;

	if (!core->opened)
		return -OCF_ERR_CORE_NOT_AVAIL;

	waiter = env_zalloc(sizeof(*waiter), ENV_MEM_NORMAL);
	if (!waiter)
		return -OCF_ERR_NO_MEM;

	/* Get core for checkpoint duration */
	if (!env_refcnt_inc(&core->refcnt)) {
		env_free(waiter);
		return -OCF_ERR_CORE_NOT_AVAIL;
	}

	waiter->core = core;
	waiter->cmpl = cmpl;
	waiter->priv = priv;

	env_spinlock_lock_irqsave(&cache->checkpointer.lock, flags);
	list_add_tail(&waiter->list, &state->waiters);
	state->requested = true;
	env_atomic_set(&cache->checkpointer.pending, 1);
	env_atomic_set(&cache->checkpointer.requested, 1);
	state->next_deadline = duration ?
			env_get_tick_count() + env_secs_to_ticks(duration) : 0;
	env_spinlock_unlock_irqrestore(&cache->checkpointer.lock, flags);

	_ocf_checkpoint_kick(cache);

	env_refcnt_dec(&core->refcnt);

	return 0;
}

int ocf_mngt_cache_set_checkpoint_target(ocf_cache_t cache, uint32_t target)
{
	OCF_CHECK_NULL(cache);

	if (target < OCF_CHECKPOINT_TARGET_MIN ||
			target > OCF_CHECKPOINT_TARGET_MAX) {
		return -OCF_ERR_INVAL;
	}

	if (ocf_cache_is_standby(cache))
		return -OCF_ERR_CACHE_STANDBY;

	cache->conf_meta->checkpoint_target = target;

	return 0;
}

int ocf_mngt_cache_get_checkpoint_target(ocf_cache_t cache, uint32_t *target)
{
	OCF_CHECK_NULL(cache);
	OCF_CHECK_NULL(target);

	if (ocf_cache_is_standby(cache))
		return -OCF_ERR_CACHE_STANDBY;

	*target = cache->conf_meta->checkpoint_target;

	return 0;
}

int ocf_mngt_cache_set_checkpoint_order(ocf_cache_t cache,
		ocf_checkpoint_order order)
{
	OCF_CHECK_NULL(cache);

	if (order < 0 || order >= ocf_checkpoint_order_max)
		return -OCF_ERR_INVAL;

	if (ocf_cache_is_standby(cache))
		return -OCF_ERR_CACHE_STANDBY;

	cache->conf_meta->checkpoint_order = order;

	return 0;
}

int ocf_mngt_cache_get_checkpoint_order(ocf_cache_t cache,
		ocf_checkpoint_order *order)
{
	OCF_CHECK_NULL(cache);
	OCF_CHECK_NULL(order);

	if (ocf_cache_is_standby(cache))
		return -OCF_ERR_CACHE_STANDBY;

	*order = cache->conf_meta->checkpoint_order;

	return 0;
}
