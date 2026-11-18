/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf/ocf.h"
#include "ocf_timer.h"
#include "ocf_cache_priv.h"
#include "ocf_ctx_priv.h"

static inline bool _ocf_timer_before(uint64_t a, uint64_t b)
{
	return (int64_t)(a - b) < 0;
}

static inline uint64_t _ocf_timer_due(uint64_t now, uint32_t ms)
{
	return now + env_secs_to_ticks(ms) / 1000;
}

static void _ocf_timer_queue(ocf_timer_t timer,
		struct ocf_timer_event *event, uint64_t due)
{
	struct ocf_timer_event *iter;

	event->queued = true;
	event->due = due;

	list_for_each_entry(iter, &timer->queue, list) {
		if (_ocf_timer_before(due, iter->due)) {
			list_add_tail(&event->list, &iter->list);
			return;
		}
	}

	list_add_tail(&event->list, &timer->queue);
}

static struct ocf_timer_event *_ocf_timer_first(ocf_timer_t timer)
{
	return list_first_entry(&timer->queue, struct ocf_timer_event, list);
}

static void _ocf_timer_program(ocf_timer_t timer, uint64_t now)
{
	ocf_cache_t cache = ocf_timer_get_cache(timer);
	struct ocf_timer_event *first;
	uint64_t ms = 0;

	if (!timer->started || list_empty(&timer->queue))
		return;

	first = _ocf_timer_first(timer);

	if (_ocf_timer_before(now, first->due)) {
		/* Round up, so that the event is due when the timer fires */
		ms = env_ticks_to_msecs(first->due - now +
				env_secs_to_ticks(1) / 1000 - 1);
	}

	ctx_timer_set(cache->owner, timer, ms);
}

int ocf_timer_init(ocf_cache_t cache)
{
	ocf_timer_t timer = &cache->timer;
	int result;

	result = env_spinlock_init(&timer->lock);
	if (result)
		return result;

	INIT_LIST_HEAD(&timer->queue);
	timer->started = false;
	timer->priv = NULL;

	return 0;
}

void ocf_timer_deinit(ocf_cache_t cache)
{
	env_spinlock_destroy(&cache->timer.lock);
}

int ocf_timer_start(ocf_cache_t cache)
{
	ocf_timer_t timer = &cache->timer;
	unsigned long flags;
	int result;

	result = ctx_timer_init(cache->owner, timer);
	if (result)
		return result;

	env_spinlock_lock_irqsave(&timer->lock, flags);
	timer->started = true;
	env_spinlock_unlock_irqrestore(&timer->lock, flags);

	return 0;
}

void ocf_timer_stop(ocf_cache_t cache)
{
	ocf_timer_t timer = &cache->timer;
	struct ocf_timer_event *event;
	unsigned long flags;

	env_spinlock_lock_irqsave(&timer->lock, flags);
	timer->started = false;
	while (!list_empty(&timer->queue)) {
		event = _ocf_timer_first(timer);
		list_del(&event->list);
		event->queued = false;
	}
	env_spinlock_unlock_irqrestore(&timer->lock, flags);

	ctx_timer_stop(cache->owner, timer);
}

void ocf_timer_event_init(ocf_timer_t timer, struct ocf_timer_event *event,
		ocf_timer_event_fn_t fn)
{
	event->timer = timer;
	event->fn = fn;
	INIT_LIST_HEAD(&event->list);
	event->queued = false;
	INIT_LIST_HEAD(&event->run_list);
}

void ocf_timer_event_set(struct ocf_timer_event *event, uint32_t ms)
{
	ocf_timer_t timer = event->timer;
	struct ocf_timer_event *old_first;
	unsigned long flags;
	uint64_t now, due;

	env_spinlock_lock_irqsave(&timer->lock, flags);
	if (!timer->started) {
		env_spinlock_unlock_irqrestore(&timer->lock, flags);
		return;
	}

	now = env_get_tick_count();
	old_first = _ocf_timer_first(timer);

	if (event->queued) {
		list_del(&event->list);
		event->queued = false;
	}

	if (ms != OCF_TIMER_NEVER) {
		due = _ocf_timer_due(now, ms);
		_ocf_timer_queue(timer, event, due);
	}

	if (event == old_first || event == _ocf_timer_first(timer))
		_ocf_timer_program(timer, now);

	env_spinlock_unlock_irqrestore(&timer->lock, flags);
}

void ocf_timer_run(ocf_timer_t timer)
{
	struct ocf_timer_event *event;
	struct list_head due;
	unsigned long flags;
	uint64_t now;

	OCF_CHECK_NULL(timer);

	INIT_LIST_HEAD(&due);

	env_spinlock_lock_irqsave(&timer->lock, flags);
	now = env_get_tick_count();
	while (!list_empty(&timer->queue)) {
		event = list_first_entry(&timer->queue,
				struct ocf_timer_event, list);
		if (_ocf_timer_before(now, event->due))
			break;
		list_del(&event->list);
		event->queued = false;
		list_add_tail(&event->run_list, &due);
	}

	_ocf_timer_program(timer, now);
	env_spinlock_unlock_irqrestore(&timer->lock, flags);

	/*
	 * The events may be re-set in the meantime, so we use another
	 * list head (event->run_list) for the due queue.
	 */
	while (!list_empty(&due)) {
		event = list_first_entry(&due, struct ocf_timer_event,
				run_list);
		list_del(&event->run_list);
		event->fn(event);
	}
}

void ocf_timer_set_priv(ocf_timer_t timer, void *priv)
{
	OCF_CHECK_NULL(timer);
	timer->priv = priv;
}

void *ocf_timer_get_priv(ocf_timer_t timer)
{
	OCF_CHECK_NULL(timer);
	return timer->priv;
}

ocf_cache_t ocf_timer_get_cache(ocf_timer_t timer)
{
	OCF_CHECK_NULL(timer);
	return container_of(timer, struct ocf_cache, timer);
}
