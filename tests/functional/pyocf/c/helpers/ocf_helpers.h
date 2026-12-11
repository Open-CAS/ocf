/*
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>

bool ocf_is_block_size_4k(void);

size_t ocf_sizeof_stats_usage(void);
size_t ocf_sizeof_stats_requests(void);
size_t ocf_sizeof_stats_blocks(void);
size_t ocf_sizeof_stats_prefetch(void);
size_t ocf_sizeof_stats_errors(void);
