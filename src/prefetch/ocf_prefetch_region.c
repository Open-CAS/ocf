/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ocf_prefetch_region_priv.h"
#include "../ocf_cache_priv.h"
#include "../ocf_def_priv.h"
#include "../utils/utils_cache_line.h"
#include "ocf/ocf_def.h"
#include "ocf/prefetch/region.h"

#define OCF_PF_IS_POWER_OF_2(v) (((v) & ((v) - 1)) == 0)

static inline struct ocf_pf_region_policy_config *
ocf_pf_region_get_config(ocf_cache_t cache)
{
	return (void *)&cache->conf_meta->prefetch[ocf_pf_region].data;
}

void ocf_pf_region_setup(ocf_cache_t cache)
{
	struct ocf_pf_region_policy_config *config;

	config = ocf_pf_region_get_config(cache);
	config->region_size = OCF_PF_REGION_SIZE_DEFAULT;
	config->region_count = OCF_PF_REGION_COUNT_DEFAULT;
	config->max_io_size = OCF_PF_REGION_MAX_IO_SIZE_DEFAULT;
}

static bool ocf_pf_region_check_size(ocf_cache_t cache, uint32_t region_size,
		uint32_t region_count)
{
	uint64_t total_size = (uint64_t)region_size * region_count;

	if (total_size > OCF_PF_MAX_TOTAL) {
		ocf_cache_log(cache, log_err, "Failed to set prefetch parameter - "
				"region size (%u bytes) multiplied by region count "
				"(%u) must not be greater than the total IO "
				"size allowed for prefetcher (%llu bytes).\n",
				region_size, region_count, OCF_PF_MAX_TOTAL);

		return false;
	}

	return true;
}

int ocf_pf_region_set_param(ocf_cache_t cache, uint32_t param_id,
		uint32_t param_value)
{
	struct ocf_pf_region_policy_config *config;

	config = ocf_pf_region_get_config(cache);

	switch (param_id) {
	case ocf_pf_region_size:
		if (param_value < OCF_PF_REGION_SIZE_MIN ||
				param_value > OCF_PF_REGION_SIZE_MAX) {
			ocf_cache_log(cache, log_err, "Failed to set prefetch "
					"parameter - region size outside "
					"of range <%llu-%llu>\n",
					OCF_PF_REGION_SIZE_MIN,
					OCF_PF_REGION_SIZE_MAX);
			return -OCF_ERR_INVAL;
		}

		if (!OCF_PF_IS_POWER_OF_2(param_value)) {
			ocf_cache_log(cache, log_err, "Failed to set prefetch "
					"parameter - region size must be "
					"a power of two\n");
			return -OCF_ERR_INVAL;
		}

		if (!ocf_pf_region_check_size(cache, param_value, config->region_count))
			return -OCF_ERR_INVAL;

		config->region_size = param_value;
		ocf_cache_log(cache, log_info, "Region prefetch region size: "
				"%u bytes\n", config->region_size);

		break;
	case ocf_pf_region_count:
		if (param_value < OCF_PF_REGION_COUNT_MIN ||
				param_value > OCF_PF_REGION_COUNT_MAX) {
			ocf_cache_log(cache, log_err, "Failed to set prefetch "
					"parameter - region count outside "
					"of range <%u-%u>\n",
					OCF_PF_REGION_COUNT_MIN,
					OCF_PF_REGION_COUNT_MAX);
			return -OCF_ERR_INVAL;
		}

		if (!ocf_pf_region_check_size(cache, config->region_size, param_value))
			return -OCF_ERR_INVAL;

		config->region_count = param_value;
		ocf_cache_log(cache, log_info, "Region prefetch region count: "
				"%u region(s)\n", config->region_count);

		break;
	case ocf_pf_region_max_io_size:
		if (param_value < OCF_PF_REGION_MAX_IO_SIZE_MIN ||
				param_value > OCF_PF_REGION_MAX_IO_SIZE_MAX) {
			ocf_cache_log(cache, log_err, "Failed to set prefetch "
					"parameter - maximum IO size outside "
					"of range <%llu-%llu>\n",
					OCF_PF_REGION_MAX_IO_SIZE_MIN,
					OCF_PF_REGION_MAX_IO_SIZE_MAX);
			return -OCF_ERR_INVAL;
		}

		config->max_io_size = param_value;
		ocf_cache_log(cache, log_info, "Region prefetch maximum "
				"IO size: %u bytes\n", config->max_io_size);

		break;
	default:
		return -OCF_ERR_INVAL;
	}

	return 0;
}

int ocf_pf_region_get_param(ocf_cache_t cache, uint32_t param_id,
		uint32_t *param_value)
{
	struct ocf_pf_region_policy_config *config;

	config = ocf_pf_region_get_config(cache);

	switch (param_id) {
	case ocf_pf_region_size:
		*param_value = config->region_size;
		break;
	case ocf_pf_region_count:
		*param_value = config->region_count;
		break;
	case ocf_pf_region_max_io_size:
		*param_value = config->max_io_size;
		break;
	default:
		return -OCF_ERR_INVAL;
	}

	return 0;
}

void ocf_pf_region_get_range(struct ocf_request *req,
		struct ocf_pf_range *range)
{
	struct ocf_pf_region_policy_config *config;
	uint64_t region_lines, first, last;

	range->core_line_first = 0;
	range->core_line_count = 0;

	config = ocf_pf_region_get_config(req->cache);
	if (req->bytes > config->max_io_size)
		return;

	region_lines = OCF_MAX(ocf_bytes_2_lines(req->cache, config->region_size), 1);

	/* Nothing to prefetch if the whole region spans only one cache line. */
	if (config->region_count < 2 && region_lines < 2)
		return;

	/* Can be quickly masked as region_lines is a power of two as well. */
	first = req->core_line_first & ~(region_lines - 1);
	last = req->core_line_last | (region_lines - 1);

	/* Resize the range to additional regions. */
	last += (config->region_count - 1) * region_lines;

	range->core_line_first = first;
	range->core_line_count = last - first + 1;
}
