/*
 * Copyright(c) 2019-2022 Intel Corporation
 * Copyright(c) 2023-2025 Huawei Technologies
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf/ocf.h"
#include "ocf_env_refcnt.h"
#include "../engine/cache_engine.h"
#include "../engine/engine_common.h"
#include "../ocf_request.h"
#include "utils_pipeline.h"

#define OCF_PL_DEBUG 0
#if OCF_PL_DEBUG == 1
#define OCF_DEBUG_LOG(cache, format, ...) \
	ocf_cache_log(cache, log_debug, format, ##__VA_ARGS__)
#else
#define OCF_DEBUG_LOG(cache, format, ...)
#endif

#define OCF_PIPELINE_ALIGNMENT 64

struct ocf_pipeline {
	struct ocf_pipeline_properties *properties;
	struct ocf_request *req;
	ocf_pipeline_step_t step;
	ocf_pipeline_arg_t arg;
	bool rollback;
	bool finish;
	int error;

	void *priv;
};

static int _ocf_pipeline_run_step(struct ocf_request *req)
{
	ocf_pipeline_t pipeline = req->priv;
	ocf_pipeline_step_t step;
	ocf_pipeline_arg_t arg;

	if (pipeline->finish) {
		pipeline->properties->finish(pipeline, pipeline->priv,
				pipeline->error);
		return 0;
	}

	while (true) {
		step = pipeline->step;
		OCF_DEBUG_LOG(req->cache, "PL STEP: %s\n", step->name);
		switch (step->type) {
		case ocf_pipeline_step_single:
			pipeline->step++;
			step->hndl(pipeline, pipeline->priv, &step->arg);
			return 0;
		case ocf_pipeline_step_conditional:
			pipeline->step++;
			if (step->pred(pipeline, pipeline->priv, &step->arg)) {
				step->hndl(pipeline, pipeline->priv, &step->arg);
				return 0;
			}
			continue;
		case ocf_pipeline_step_foreach:
			if (!pipeline->arg)
				pipeline->arg = &step->args[0];
			arg = pipeline->arg;
			if (arg->type == ocf_pipeline_arg_terminator) {
				pipeline->arg = NULL;
				pipeline->step++;
				continue;
			}
			step->hndl(pipeline, pipeline->priv, arg);
			pipeline->arg++;
			return 0;
		case ocf_pipeline_step_foreach_conditional:
			if (!pipeline->arg)
				pipeline->arg = &step->args[0];
			arg = pipeline->arg;
			if (arg->type == ocf_pipeline_arg_terminator) {
				pipeline->arg = NULL;
				pipeline->step++;
				continue;
			}
			if (step->pred(pipeline, pipeline->priv, arg)) {
				step->hndl(pipeline, pipeline->priv, arg);
				pipeline->arg++;
				return 0;
			}
			pipeline->arg++;
			continue;
		case ocf_pipeline_step_terminator:
			pipeline->properties->finish(pipeline, pipeline->priv,
					pipeline->error);
			return 0;
		default:
			ENV_BUG();
		}
	}

	return 0;
}

int ocf_pipeline_create(ocf_pipeline_t *pipeline, ocf_cache_t cache,
		struct ocf_pipeline_properties *properties)
{
	ocf_pipeline_t tmp_pipeline;
	struct ocf_request *req;

	tmp_pipeline = env_vzalloc(sizeof(*tmp_pipeline) +
			properties->priv_size + OCF_PIPELINE_ALIGNMENT);
	if (!tmp_pipeline)
		return -OCF_ERR_NO_MEM;

	if (properties->priv_size > 0) {
		uintptr_t priv = (uintptr_t)tmp_pipeline + sizeof(*tmp_pipeline);
		priv = OCF_DIV_ROUND_UP(priv, OCF_PIPELINE_ALIGNMENT) * OCF_PIPELINE_ALIGNMENT;
		tmp_pipeline->priv = (void *)priv;
	}

	req = ocf_req_new_mngt(cache, cache->mngt_queue);
	if (!req) {
		env_vfree(tmp_pipeline);
		return -OCF_ERR_NO_MEM;
	}

	tmp_pipeline->properties = properties;
	tmp_pipeline->req = req;
	tmp_pipeline->step = &properties->steps[0];
	tmp_pipeline->arg = NULL;
	tmp_pipeline->rollback = false;
	tmp_pipeline->finish = false;
	tmp_pipeline->error = 0;

	req->info.internal = true;
	req->engine_handler = _ocf_pipeline_run_step;
	req->priv = tmp_pipeline;

	*pipeline = tmp_pipeline;

	return 0;
}

void ocf_pipeline_destroy(ocf_pipeline_t pipeline)
{
	ocf_req_put(pipeline->req);
	env_vfree(pipeline);
}

void ocf_pipeline_set_priv(ocf_pipeline_t pipeline, void *priv)
{
	pipeline->priv = priv;
}

void *ocf_pipeline_get_priv(ocf_pipeline_t pipeline)
{
	return pipeline->priv;
}

void ocf_pipeline_next(ocf_pipeline_t pipeline)
{
	ocf_queue_push_req(pipeline->req, OCF_QUEUE_PRIO_HIGH);
}

void ocf_pipeline_repeat(ocf_pipeline_t pipeline)
{
	pipeline->step--;
	ocf_queue_push_req(pipeline->req, 0);
}

void ocf_pipeline_rollback(ocf_pipeline_t pipeline, int error)
{
	pipeline->rollback = true;
	pipeline->error = error;
	pipeline->step = &pipeline->properties->rollback[0];
	pipeline->arg = NULL;

	ocf_queue_push_req(pipeline->req, OCF_QUEUE_PRIO_HIGH);
}

void ocf_pipeline_finish(ocf_pipeline_t pipeline, int error)
{
	pipeline->finish = true;
	if (!pipeline->rollback)
		pipeline->error = error;
	ocf_queue_push_req(pipeline->req, OCF_QUEUE_PRIO_HIGH);
}

static void _ocf_pipeline_continue_on_zero_refcnt_cb(void *priv)
{
	ocf_pipeline_next((ocf_pipeline_t)priv);
}

void ocf_pipeline_continue_on_zero_refcnt(ocf_pipeline_t pipeline,
		struct env_refcnt *refcnt)
{
	env_refcnt_register_zero_cb(refcnt,
			_ocf_pipeline_continue_on_zero_refcnt_cb, pipeline);
}
