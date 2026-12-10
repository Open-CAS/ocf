/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

int timer_thread_init(ocf_timer_t timer);
void timer_thread_set(ocf_timer_t timer, uint32_t ms);
void timer_thread_stop(ocf_timer_t timer);
