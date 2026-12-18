/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __OCF_TIMER_H__
#define __OCF_TIMER_H__

/**
 * @file
 * @brief OCF timer API
 *
 * Each cache with an attached cache device has a timer. OCF uses it to run
 * its background services (like the cleaner) when they are due. The adapter
 * provides a one-shot timer through struct ocf_timer_ops and calls
 * ocf_timer_run() when the time requested by the last ocf_timer_ops::set()
 * has elapsed.
 */

/**
 * @brief Run the timer events that are due
 *
 * To be called by the adapter once the time requested by the last
 * ocf_timer_ops::set() has elapsed. The events run in the context of the
 * caller and may start asynchronous work on the management queue of the
 * cache; the function does not wait for it. Calls for one timer must not
 * overlap.
 *
 * @param[in] timer Timer handle
 */
void ocf_timer_run(ocf_timer_t timer);

/**
 * @brief Set timer private data
 *
 * @param[in] timer Timer handle
 * @param[in] priv Private data
 */
void ocf_timer_set_priv(ocf_timer_t timer, void *priv);

/**
 * @brief Get timer private data
 *
 * @param[in] timer Timer handle
 *
 * @retval Timer private data
 */
void *ocf_timer_get_priv(ocf_timer_t timer);

/**
 * @brief Get cache instance to which the timer belongs
 *
 * @param[in] timer Timer handle
 *
 * @retval Cache instance
 */
ocf_cache_t ocf_timer_get_cache(ocf_timer_t timer);

#endif /* __OCF_TIMER_H__ */
