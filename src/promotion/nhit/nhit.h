/*
 * Copyright(c) 2019-2021 Intel Corporation
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __NHIT_H__
#define __NHIT_H__

#include "ocf/ocf.h"
#include "../../ocf_request.h"
#include "../promotion.h"
#include "nhit_structs.h"

void nhit_setup(ocf_cache_t cache);

ocf_error_t nhit_pre_init(ocf_cache_t cache, void **ctx);

void nhit_init(ocf_promotion_policy_t policy, void *ctx);

void nhit_deinit(ocf_promotion_policy_t policy);

ocf_error_t nhit_set_param(ocf_cache_t cache, uint8_t param_id,
		uint32_t param_value);

ocf_error_t nhit_get_param(ocf_cache_t cache, uint8_t param_id,
		uint32_t *param_value);

void nhit_req_purge(ocf_promotion_policy_t policy,
		struct ocf_request *req);

bool nhit_req_should_promote(ocf_promotion_policy_t policy,
		struct ocf_request *req);

#endif /* __NHIT_H__ */
