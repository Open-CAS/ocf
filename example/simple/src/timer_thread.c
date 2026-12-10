/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <stdlib.h>
#include <errno.h>
#include <time.h>
#include <pthread.h>

#include <ocf/ocf.h>
#include "timer_thread.h"

struct timer_thread {
	pthread_t thread;
	pthread_mutex_t mutex;
	pthread_cond_t cv;
	struct timespec deadline;
	bool set;
	bool stop;
	ocf_timer_t timer;
};

/* Wait for the deadline and run the timer events that are due */
static void *run(void *arg)
{
	struct timer_thread *tt = arg;

	pthread_mutex_lock(&tt->mutex);
	while (!tt->stop) {
		if (!tt->set) {
			pthread_cond_wait(&tt->cv, &tt->mutex);
		} else if (pthread_cond_timedwait(&tt->cv, &tt->mutex,
					&tt->deadline) == ETIMEDOUT) {
			tt->set = false;
			pthread_mutex_unlock(&tt->mutex);
			ocf_timer_run(tt->timer);
			pthread_mutex_lock(&tt->mutex);
		}
	}
	pthread_mutex_unlock(&tt->mutex);

	return NULL;
}

int timer_thread_init(ocf_timer_t timer)
{
	struct timer_thread *tt = calloc(1, sizeof(*tt));
	pthread_condattr_t attr;

	if (!tt)
		return -1;

	pthread_condattr_init(&attr);
	pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
	pthread_cond_init(&tt->cv, &attr);
	pthread_mutex_init(&tt->mutex, NULL);
	tt->timer = timer;
	ocf_timer_set_priv(timer, tt);

	if (pthread_create(&tt->thread, NULL, run, tt)) {
		free(tt);
		return -1;
	}

	return 0;
}

/* Called under OCF spinlock, so it only stores the deadline */
void timer_thread_set(ocf_timer_t timer, uint32_t ms)
{
	struct timer_thread *tt = ocf_timer_get_priv(timer);
	struct timespec ts;
	uint64_t ns;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	ns = ts.tv_nsec + ms * 1000000ULL;
	ts.tv_sec += ns / 1000000000;
	ts.tv_nsec = ns % 1000000000;

	pthread_mutex_lock(&tt->mutex);
	tt->deadline = ts;
	tt->set = true;
	pthread_cond_signal(&tt->cv);
	pthread_mutex_unlock(&tt->mutex);
}

void timer_thread_stop(ocf_timer_t timer)
{
	struct timer_thread *tt = ocf_timer_get_priv(timer);

	pthread_mutex_lock(&tt->mutex);
	tt->stop = true;
	pthread_cond_signal(&tt->cv);
	pthread_mutex_unlock(&tt->mutex);

	pthread_join(tt->thread, NULL);
	free(tt);
}
