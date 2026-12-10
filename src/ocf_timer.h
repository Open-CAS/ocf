/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __OCF_TIMER_PRIV_H__
#define __OCF_TIMER_PRIV_H__

#include "ocf/ocf.h"
#include "ocf_env.h"

/* Setting to OCF_TIMER_NEVER effectively cancels the event */
#define OCF_TIMER_NEVER ((uint32_t)-1)

struct ocf_timer_event;

typedef void (*ocf_timer_event_fn_t)(struct ocf_timer_event *event);

struct ocf_timer_event {
	ocf_timer_t timer;
	ocf_timer_event_fn_t fn;
	struct list_head list;
	bool queued;
	struct list_head run_list;
	uint64_t due;
};

struct ocf_timer {
	env_spinlock lock;
	struct list_head queue;
	bool started;
	void *priv;
};

int ocf_timer_init(ocf_cache_t cache);

void ocf_timer_deinit(ocf_cache_t cache);

int ocf_timer_start(ocf_cache_t cache);

void ocf_timer_stop(ocf_cache_t cache);

void ocf_timer_event_init(ocf_timer_t timer, struct ocf_timer_event *event,
		ocf_timer_event_fn_t fn);

void ocf_timer_event_set(struct ocf_timer_event *event, uint32_t ms);

#endif /* __OCF_TIMER_PRIV_H__ */
