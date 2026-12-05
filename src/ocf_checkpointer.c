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

/* Lines of the largest portion of any cache line size */
#define OCF_CHECKPOINT_BUFFER_LINES (100 * MiB / ocf_cache_line_size_min)

/* The steps are to not occupy the mngt_queue for too long */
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

/* Largest change of the depth per portion, in 1/1024, about 15% */
#define OCF_CHECKPOINT_PACE_STEP_MAX 154

struct ocf_core_checkpoint_waiter {
	struct list_head list;
	ocf_core_t core;
	ocf_core_checkpoint_end_t cmpl;
	void *priv;
};

static void _ocf_checkpoint_complete(struct list_head *list, int error)
{
	struct ocf_core_checkpoint_waiter *waiter, *tmp;

	list_for_each_entry_safe(waiter, tmp, list, list) {
		list_del(&waiter->list);
		waiter->cmpl(waiter->core, waiter->priv, error);
		env_free(waiter);
	}
}

static void _ocf_checkpoint_take_waiters(
		struct ocf_core_checkpoint_state *state,
		struct list_head *list)
{
	struct ocf_core_checkpoint_waiter *waiter, *tmp;

	list_for_each_entry_safe(waiter, tmp, &state->waiters, list)
		list_move_tail(&waiter->list, list);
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
 * the rest is a reserve.
 */

static void _ocf_checkpoint_pace_init(struct ocf_checkpoint_pace *pace)
{
	pace->deadline = 0;
	pace->lines = 0;
	pace->depth = 1024;
	pace->duty = OCF_CHECKPOINT_PACE_DUTY;
	pace->line_time = 0;
	pace->planned = 0;
}

static void _ocf_checkpoint_pace_start(struct ocf_checkpoint_pace *pace,
		uint64_t now, uint64_t deadline, uint32_t lines,
		uint32_t portion_max)
{
	pace->start = now;
	pace->deadline = deadline;
	pace->lines = lines;
	pace->portion_max = portion_max;
	pace->depth = OCF_MIN(pace->depth, (uint64_t)portion_max * 1024);
	pace->planned = 0;
}

static uint32_t _ocf_checkpoint_pace_portion(struct ocf_checkpoint_pace *pace)
{
	return pace->depth / 1024;
}

static void _ocf_checkpoint_pace_portion_done(struct ocf_checkpoint_pace *pace,
		uint64_t now, uint32_t count, uint64_t busy, uint32_t left,
		uint32_t target)
{
	uint64_t elapsed = now - pace->start;
	uint64_t portion, done, planned_line_time, slot, used, due, lead;
	int64_t load, err, step;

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

	used = elapsed > pace->planned ? elapsed - pace->planned : 0;
	load = OCF_MIN(used * 1024 / slot, 2048ULL);

	pace->duty += (load - pace->duty) / OCF_CHECKPOINT_PACE_DUTY_AVG;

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

	portion = _ocf_checkpoint_pace_portion(pace);

	/*
	 * Start the next portion so that it completes when its last line is
	 * due
	 */
	due = planned_line_time *
			OCF_MIN(done + portion, (uint64_t)pace->lines) /
			1024;
	lead = pace->line_time * portion;
	pace->planned = due > lead ? due - lead : 0;
}

/* Time in ms from now until the next portion is due, 0 - now */
static uint32_t _ocf_checkpoint_pace_due_in(struct ocf_checkpoint_pace *pace,
		uint64_t now)
{
	uint64_t elapsed = now - pace->start;

	if (elapsed >= pace->planned)
		return 0;

	return env_ticks_to_msecs(pace->planned - elapsed);
}

/*
 * Next portion of a flush that is not paced: about a second of flushing, by
 * the time the last one took
 */
static uint32_t _ocf_checkpoint_unpaced_portion(ocf_cache_t cache,
		uint32_t portion, uint64_t busy)
{
	uint64_t next = (uint64_t)portion * env_secs_to_ticks(1) /
			OCF_MAX(busy, 1ULL);

	next = OCF_MIN(next, (uint64_t)OCF_CHECKPOINT_PORTION_MAX);

	return OCF_MAX(next, (uint64_t)OCF_CHECKPOINT_PORTION_MIN);
}

/* Time in ms until the next step of the core is due, 0 - now */
static uint32_t _ocf_checkpoint_due_in(ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;

	if (state->requested || state->marking)
		return 0;

	if (!state->active)
		return OCF_TIMER_NEVER;

	if (!state->paced || !state->left)
		return 0;

	return _ocf_checkpoint_pace_due_in(&state->pace, env_get_tick_count());
}

static void _ocf_checkpoint_check_done(ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	struct list_head list;
	unsigned long flags;
	bool done = false;

	INIT_LIST_HEAD(&list);

	env_spinlock_lock_irqsave(&state->lock, flags);
	if (state->active && !state->requested &&
			state->swept == state->buckets) {
		done = true;
		_ocf_checkpoint_take_waiters(state, &list);
		state->active = false;
	}
	env_spinlock_unlock_irqrestore(&state->lock, flags);

	if (done)
		_ocf_checkpoint_complete(&list, 0);
}

static void _ocf_checkpoint_step_done(ocf_core_t core, uint32_t interval)
{
	ocf_cache_t cache = ocf_core_get_cache(core);
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	struct ocf_request *req;
	unsigned long flags;

	env_spinlock_lock_irqsave(&state->lock, flags);
	if (state->requested)
		interval = 0;
	req = state->req;
	state->req = NULL;
	state->stepping = false;
	ocf_timer_event_set(&state->event, interval);
	env_spinlock_unlock_irqrestore(&state->lock, flags);

	ocf_req_put(req);
	env_refcnt_dec(&core->refcnt);
	env_refcnt_dec(&cache->refcnt.metadata);
}

static int _ocf_checkpoint_mark_step(struct ocf_request *req);
static int _ocf_checkpoint_sweep_step(struct ocf_request *req);

static void _ocf_checkpoint_push(ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	struct ocf_request *req = state->req;

	if (state->requested || state->marking)
		req->engine_handler = _ocf_checkpoint_mark_step;
	else
		req->engine_handler = _ocf_checkpoint_sweep_step;

	ocf_queue_push_req(req, 0);
}

static void _ocf_checkpoint_step_next(ocf_core_t core)
{
	ocf_cache_t cache = ocf_core_get_cache(core);
	uint32_t interval;

	interval = _ocf_checkpoint_due_in(core);
	if (interval) {
		_ocf_checkpoint_step_done(core, interval);
		return;
	}

	/*
	 * Let a stop, a detach or a purge of the cache, or a removal of the
	 * core, waiting for the references go first
	 */
	if (env_refcnt_frozen(&cache->refcnt.metadata) ||
			env_refcnt_frozen(&core->refcnt)) {
		_ocf_checkpoint_step_done(core, OCF_CHECKPOINT_RETRY_MS);
		return;
	}

	_ocf_checkpoint_push(core);
}

static void _ocf_checkpoint_flush_start(ocf_core_t core)
{
	ocf_cache_t cache = ocf_core_get_cache(core);
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	uint64_t now = env_get_tick_count();

	state->paced = state->left && state->deadline > now;
	if (!state->paced) {
		/* Sized by the speed of the core after the first portion */
		state->portion = OCF_CHECKPOINT_PORTION_MIN;
		return;
	}

	_ocf_checkpoint_pace_start(&state->pace, now, state->deadline,
			state->left, OCF_CHECKPOINT_PORTION_MAX);
	state->portion = _ocf_checkpoint_pace_portion(&state->pace);
}

static void _ocf_checkpoint_sweep_init(ocf_core_t core)
{
	ocf_cache_t cache = ocf_core_get_cache(core);
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	uint32_t buckets = ocf_metadata_hash_entries(&cache->metadata);

	state->order = cache->conf_meta->checkpoint_order;
	state->buckets = buckets;

	switch (state->order) {
	case ocf_checkpoint_order_spread:
		state->span = OCF_MAX(OCF_CHECKPOINT_SPAN_BYTES /
				ocf_line_size(cache), 1ULL);
		break;
	default:
		state->span = buckets;
	}

	ENV_BUG_ON(ocf_generator_bisect_init(&state->span_order,
			OCF_DIV_ROUND_UP(buckets, state->span), 0));
	state->bucket = 0;
	state->span_end = 0;
	state->swept = 0;
}

static void _ocf_checkpoint_mark_end(ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	struct list_head list;
	unsigned long flags;
	bool done = false;

	INIT_LIST_HEAD(&list);

	env_spinlock_lock_irqsave(&state->lock, flags);
	state->marking = false;
	if (!state->active) {
		/* Aborted meanwhile */
		done = true;
	} else if (!state->left && !state->requested) {
		/* Nothing to do */
		_ocf_checkpoint_take_waiters(state, &list);
		state->active = false;
		done = true;
	}
	env_spinlock_unlock_irqrestore(&state->lock, flags);

	if (done) {
		_ocf_checkpoint_complete(&list, 0);
		return;
	}

	_ocf_checkpoint_sweep_init(core);
	_ocf_checkpoint_flush_start(core);
}

static int _ocf_checkpoint_mark_step(struct ocf_request *req)
{
	ocf_core_t core = req->priv;
	ocf_cache_t cache = req->cache;
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	ocf_cache_line_t terminator =
			ocf_metadata_terminator_line(&cache->metadata);
	uint64_t buckets = ocf_metadata_hash_entries(&cache->metadata);
	ocf_core_id_t core_id = ocf_core_get_id(core), line_core_id;
	ocf_cache_line_t line, bucket, end;
	uint64_t core_line;
	unsigned lock_idx;
	unsigned long flags;
	uint32_t step = 0;
	bool marking, mark;

	env_spinlock_lock_irqsave(&state->lock, flags);
	if (state->requested) {
		state->requested = false;
		state->marking = true;
		state->mark_bucket = 0;
		state->deadline = state->next_deadline;
		state->left = 0;
	}
	marking = state->marking;
	env_spinlock_unlock_irqrestore(&state->lock, flags);

	if (!marking) {
		/* Aborted meanwhile */
		_ocf_checkpoint_step_done(core, OCF_TIMER_NEVER);
		return 0;
	}

	bucket = state->mark_bucket;
	end = OCF_MIN(buckets, (uint64_t)bucket + OCF_CHECKPOINT_STEP_BUCKETS);

	for (; bucket < end; bucket++) {
		OCF_COND_RESCHED(step, OCF_CHECKPOINT_RESCHED_BUCKETS);

		lock_idx = ocf_metadata_concurrency_next_idx(cache->mngt_queue);
		ocf_hb_id_prot_lock_rd(&cache->metadata_lock, lock_idx, bucket);

		line = ocf_metadata_get_hash(cache, bucket);
		while (line != terminator) {
			ocf_metadata_get_core_info(cache, line, &line_core_id,
					&core_line);

			if (line_core_id == core_id) {
				mark = metadata_test_valid_any(cache, line) &&
					metadata_test_dirty(cache, line);
				if (ocf_metadata_test_checkpoint(cache, line) !=
						mark) {
					ocf_metadata_set_checkpoint(cache, line,
							mark);
				}
				if (mark)
					state->left++;
			}

			line = ocf_metadata_get_collision_next(cache, line);
		}

		ocf_hb_id_prot_unlock_rd(&cache->metadata_lock, lock_idx,
				bucket);
	}

	state->mark_bucket = end;
	if (end == buckets)
		_ocf_checkpoint_mark_end(core);

	_ocf_checkpoint_step_next(core);

	return 0;
}

static void _ocf_checkpoint_next_span(ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;

	state->bucket = ocf_generator_bisect_next(&state->span_order) *
			state->span;
	state->span_end = OCF_MIN(state->bucket + state->span, state->buckets);
}

static void _ocf_checkpoint_collect(ocf_core_t core)
{
	ocf_cache_t cache = ocf_core_get_cache(core);
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	ocf_cache_line_t terminator =
			ocf_metadata_terminator_line(&cache->metadata);
	ocf_core_id_t core_id = ocf_core_get_id(core), line_core_id;
	ocf_cache_line_t line, next;
	uint64_t core_line;
	uint32_t scanned = 0, bucket_start, i, max = state->portion;
	struct flush_data *entry;
	unsigned lock_idx;
	bool bucket_done;

	state->count = 0;

	while (state->count < max && state->swept < state->buckets &&
			scanned < OCF_CHECKPOINT_STEP_BUCKETS) {
		if (state->bucket == state->span_end)
			_ocf_checkpoint_next_span(core);

		bucket_start = state->count;

		lock_idx = ocf_metadata_concurrency_next_idx(cache->mngt_queue);
		ocf_hb_id_prot_lock_rd(&cache->metadata_lock, lock_idx,
				state->bucket);

		bucket_done = true;
		next = ocf_metadata_get_hash(cache, state->bucket);
		while (next != terminator) {
			line = next;
			next = ocf_metadata_get_collision_next(cache, line);

			if (!ocf_metadata_test_checkpoint(cache, line))
				continue;

			ocf_metadata_get_core_info(cache, line, &line_core_id,
					&core_line);
			if (line_core_id != core_id)
				continue;

			if (!metadata_test_valid_any(cache, line) ||
					!metadata_test_dirty(cache, line)) {
				/* Cleaned otherwise meanwhile */
				ocf_metadata_set_checkpoint(cache, line, false);
				state->left--;
				continue;
			}

			if (state->count == max) {
				bucket_done = false;
				break;
			}

			entry = &state->data[state->count++];
			entry->cache_line = line;
			entry->core_line = core_line;
			entry->core_id = core_id;
		}

		if (!bucket_done && bucket_start > 0) {
			/* Leave the whole bucket for the next portion */
			state->count = bucket_start;
		} else {
			for (i = bucket_start; i < state->count; i++) {
				ocf_metadata_set_checkpoint(cache,
					state->data[i].cache_line, false);
				state->left--;
			}
		}

		ocf_hb_id_prot_unlock_rd(&cache->metadata_lock, lock_idx,
				state->bucket);

		if (!bucket_done)
			break;

		state->bucket++;
		state->swept++;

		if (++scanned % OCF_CHECKPOINT_RESCHED_BUCKETS == 0)
			env_cond_resched();
	}
}

static void _ocf_checkpoint_fail(ocf_core_t core, int error)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	struct list_head list;
	unsigned long flags;

	INIT_LIST_HEAD(&list);

	env_spinlock_lock_irqsave(&state->lock, flags);
	if (state->active) {
		_ocf_checkpoint_take_waiters(state, &list);
		state->requested = false;
		state->active = false;
	}
	env_spinlock_unlock_irqrestore(&state->lock, flags);

	_ocf_checkpoint_complete(&list, error);
}

static void _ocf_checkpoint_portion_end(void *priv, int error)
{
	ocf_core_t core = priv;
	ocf_cache_t cache = ocf_core_get_cache(core);
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	uint64_t busy;

	busy = env_get_tick_count() - state->ticks;

	if (error) {
		ocf_core_log(core, log_err, "Checkpoint flush failed: %d\n",
				error);
		_ocf_checkpoint_fail(core, error);
	} else {
		if (state->paced) {
			_ocf_checkpoint_pace_portion_done(&state->pace,
					env_get_tick_count(), state->count,
					busy, state->left,
					cache->conf_meta->checkpoint_target);
			state->portion = _ocf_checkpoint_pace_portion(
					&state->pace);
		} else {
			state->portion = _ocf_checkpoint_unpaced_portion(
					cache, state->portion, busy);
		}
		_ocf_checkpoint_check_done(core);
	}

	_ocf_checkpoint_step_next(core);
}

static int _ocf_checkpoint_sweep_step(struct ocf_request *req)
{
	ocf_core_t core = req->priv;
	ocf_cache_t cache = req->cache;
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	struct ocf_cleaner_attribs attribs = {
		.lock_cacheline = true,
		.cmpl_context = core,
		.cmpl_fn = _ocf_checkpoint_portion_end,
		.io_queue = cache->mngt_queue,
	};

	if (!state->active) {
		/* Aborted meanwhile */
		_ocf_checkpoint_step_done(core, OCF_TIMER_NEVER);
		return 0;
	}

	if (!state->data) {
		state->data = env_vmalloc(sizeof(*state->data) *
				OCF_CHECKPOINT_BUFFER_LINES);
		if (!state->data) {
			_ocf_checkpoint_step_done(core,
					OCF_CHECKPOINT_RETRY_MS);
			return 0;
		}
	}

	/* The order changed meanwhile */
	if (state->order != cache->conf_meta->checkpoint_order)
		_ocf_checkpoint_sweep_init(core);

	_ocf_checkpoint_collect(core);

	if (!state->count) {
		_ocf_checkpoint_check_done(core);
		_ocf_checkpoint_step_next(core);
		return 0;
	}

	ocf_cleaner_sort_flush_data(state->data, state->count);

	state->ticks = env_get_tick_count();

	ocf_metadata_start_exclusive_access(&cache->metadata_lock);
	ocf_cleaner_do_flush_data_async(cache, state->data, state->count,
			&attribs);
	ocf_metadata_end_exclusive_access(&cache->metadata_lock);

	return 0;
}

static void _ocf_checkpoint_run(ocf_core_t core)
{
	ocf_cache_t cache = ocf_core_get_cache(core);
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	struct ocf_request *req;
	unsigned long flags;

	req = ocf_req_new_mngt(cache, cache->mngt_queue);
	if (!req) {
		ocf_timer_event_set(&state->event, OCF_CHECKPOINT_RETRY_MS);
		return;
	}
	req->info.internal = true;
	req->priv = core;

	env_spinlock_lock_irqsave(&state->lock, flags);
	if (state->stepping || state->stopped)
		goto put;

	/* If refcnt is frozen, e.g. by purge or core remove, try again later */
	if (!env_refcnt_inc(&cache->refcnt.metadata))
		goto retry;
	if (!env_refcnt_inc(&core->refcnt)) {
		env_refcnt_dec(&cache->refcnt.metadata);
		goto retry;
	}

	state->stepping = true;
	state->req = req;
	ocf_timer_event_set(&state->event, OCF_TIMER_NEVER);
	env_spinlock_unlock_irqrestore(&state->lock, flags);

	_ocf_checkpoint_push(core);
	return;

retry:
	ocf_timer_event_set(&state->event, OCF_CHECKPOINT_RETRY_MS);
put:
	env_spinlock_unlock_irqrestore(&state->lock, flags);
	ocf_req_put(req);
}

static void _ocf_checkpoint_timer(struct ocf_timer_event *event)
{
	_ocf_checkpoint_run(container_of(event, struct ocf_core,
			checkpoint.event));
}

/* The core may not be added yet: it has no cache to get */
static int _ocf_checkpoint_init_core(ocf_cache_t cache, ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	int result;

	result = env_spinlock_init(&state->lock);
	if (result)
		return result;

	INIT_LIST_HEAD(&state->waiters);
	state->requested = false;
	state->marking = false;
	state->active = false;
	state->stopped = false;
	state->left = 0;
	state->buckets = 0;
	state->swept = 0;
	state->data = NULL;
	state->paced = false;
	state->portion = 0;
	state->stepping = false;
	state->req = NULL;
	_ocf_checkpoint_pace_init(&state->pace);

	ocf_timer_event_init(&cache->timer, &state->event,
			_ocf_checkpoint_timer);

	return 0;
}

int ocf_checkpointer_init(ocf_cache_t cache)
{
	ocf_core_t core;
	ocf_core_id_t core_id, failed;
	int result;

	for_each_core_all(cache, core, core_id) {
		result = _ocf_checkpoint_init_core(cache, core);
		if (result)
			goto err;
	}

	return 0;

err:
	failed = core_id;
	for_each_core_all(cache, core, core_id) {
		if (core_id == failed)
			break;
		env_spinlock_destroy(&core->checkpoint.lock);
	}

	return result;
}

void ocf_checkpointer_deinit(ocf_cache_t cache)
{
	ocf_core_t core;
	ocf_core_id_t core_id;

	for_each_core_all(cache, core, core_id) {
		env_vfree(core->checkpoint.data);
		core->checkpoint.data = NULL;
		env_spinlock_destroy(&core->checkpoint.lock);
	}
}

void ocf_core_checkpoint_abort(ocf_core_t core)
{
	struct ocf_core_checkpoint_state *state = &core->checkpoint;
	struct list_head list;
	unsigned long flags;
	int error;

	INIT_LIST_HEAD(&list);

	error = ocf_mngt_core_is_dirty(core) ? -OCF_ERR_CORE_NOT_AVAIL : 0;

	env_spinlock_lock_irqsave(&state->lock, flags);
	_ocf_checkpoint_take_waiters(state, &list);
	state->requested = false;
	state->marking = false;
	state->active = false;
	state->stopped = true;
	ocf_timer_event_set(&state->event, OCF_TIMER_NEVER);
	env_spinlock_unlock_irqrestore(&state->lock, flags);

	_ocf_checkpoint_complete(&list, error);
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

	if (!env_refcnt_inc(&core->refcnt)) {
		env_free(waiter);
		return -OCF_ERR_CORE_NOT_AVAIL;
	}

	waiter->core = core;
	waiter->cmpl = cmpl;
	waiter->priv = priv;

	env_spinlock_lock_irqsave(&state->lock, flags);
	list_add_tail(&waiter->list, &state->waiters);
	state->requested = true;
	state->active = true;
	state->stopped = false;
	state->next_deadline = duration ?
			env_get_tick_count() + env_secs_to_ticks(duration) : 0;
	env_spinlock_unlock_irqrestore(&state->lock, flags);

	_ocf_checkpoint_run(core);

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
