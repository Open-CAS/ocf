/*
 * Copyright(c) 2012-2022 Intel Corporation
 * Copyright(c) 2023-2025 Huawei Technologies Co., Ltd.
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __CLEANING_H__
#define __CLEANING_H__

#include "../metadata/metadata_cleaning_policy.h"
#include "ocf_env_refcnt.h"
#include "../ocf_timer.h"

#define SLEEP_TIME_MS (1000)

/* Cleaning policy has no work until kicked */
#define OCF_CLEANER_DISABLE OCF_TIMER_NEVER

struct ocf_request;

typedef struct ocf_cleaner *ocf_cleaner_t;

/*
 * Completion of a cleaning policy iteration: interval - time to the next one
 * in ms, OCF_CLEANER_DISABLE - none until kicked
 */
typedef void (*ocf_cleaner_end_t)(ocf_cleaner_t cleaner, uint32_t interval);

struct ocf_cleaner {
	struct env_refcnt refcnt;
	ocf_cleaning_t policy;
	void *cleaning_policy_context;
	ocf_queue_t io_queue;
	struct ocf_timer_event event;
};

/*
 * Register the cleaner with the timer of the cache and run it at once; the
 * timer stop ends it
 */
void ocf_start_cleaner(ocf_cache_t cache);

void ocf_kick_cleaner(ocf_cache_t cache);

typedef void (*ocf_cleaning_op_end_t)(void *priv, int error);

#endif /* __CLEANING_H__ */
