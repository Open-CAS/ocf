/*
 * Copyright(c) 2012-2022 Intel Corporation
 * Copyright(c) 2024 Huawei Technologies
 * Copyright(c) 2026 Unvertical
 * SPDX-License-Identifier: BSD-3-Clause
 */


#ifndef __OCF_DEF_H__
#define __OCF_DEF_H__

#include "ocf_env.h"

#define OCF_BITWIDTH(T) (sizeof(T) * __CHAR_BIT__)

#define OCF_MAX_T(T, N) \
	((T)((N) >= OCF_BITWIDTH(T) ? ~(T)0 : (((T)1u << (N)) - (T)1u)))

/**
 * @file
 * @brief OCF definitions
 */

#define OCF_VERSION_MAIN 26
#define OCF_VERSION_MAJOR 12
#define OCF_VERSION_MINOR 0

/**
 * Enabling debug statistics
 */
#ifndef OCF_CONFIG_DEBUG_STATS
#define OCF_CONFIG_DEBUG_STATS 0
#endif

/**
 * @name OCF cache definitions
 */
/**
 * Minimum value of a valid cache ID
 */
#define OCF_CACHE_ID_MIN 1
/**
 * Maximum value of a valid cache ID
 */
#define OCF_CACHE_ID_MAX 16384
/**
 * Invalid value of cache id
 */
#define OCF_CACHE_ID_INVALID 0
/**
 * Minimum cache size in bytes
 */
#define OCF_CACHE_SIZE_MIN	(40 * MiB)
/**
 * Number of cache line bits
 */
#define OCF_CACHE_LINE_BITS 29
/**
 * Max number of cache lines
 * The (1 << OCF_CACHE_LINE_BITS) left for invalid value.
 */
#define OCF_CACHE_LINE_MAX (OCF_MAX_T(uint32_t, OCF_CACHE_LINE_BITS) - 1)
/**
 * Invalid value of cache line number
 */
#define OCF_CACHE_LINE_INVALID OCF_MAX_T(uint32_t, OCF_CACHE_LINE_BITS)
/**
 * Size of cache name
 */
#define OCF_CACHE_NAME_SIZE 32
/**
 * Size of adapter name
 */
#define OCF_ADAPTER_NAME_SIZE 32
/**
 * Value to turn off fallback pass through
 */
#define OCF_CACHE_FALLBACK_PT_INACTIVE	0
/**
 * Minimum value of io error threshold
 */
#define OCF_CACHE_FALLBACK_PT_MIN_ERROR_THRESHOLD	\
	OCF_CACHE_FALLBACK_PT_INACTIVE
/**
 * Maximum value of io error threshold
 */
#define OCF_CACHE_FALLBACK_PT_MAX_ERROR_THRESHOLD	1000000
/**
 * @}
 */

/**
 * @name OCF cores definitions
 */
/**
 * Number of core id bits
 */
#define OCF_CORE_ID_BITS 14
/**
 * Maximum numbers of cores per cache instance
 * Must be smaller than (1 << OCF_CORE_ID_BITS) to leave space
 * for invalid OCF_CORE_ID_INVALID.
 */
#define OCF_CORE_NUM 4096
_Static_assert(OCF_MAX_T(uint32_t, OCF_CORE_ID_BITS) > OCF_CORE_NUM,
	       "Not enough core ID bits (OCF_CORE_ID_BITS) to "
	       "store maximum number of cores (OCF_CORE_NUM)");
/**
 * Minimum value of a valid core ID
 */
#define OCF_CORE_ID_MIN 0
/**
 * Maximum value of a valid core ID
 */
#define OCF_CORE_ID_MAX (OCF_CORE_NUM - 1)
/**
 * Invalid value of core id
 */
#define OCF_CORE_ID_INVALID OCF_CORE_NUM
/**
 * Number of core line bits
 */
#define OCF_CORE_LINE_BITS 46
/**
 * Max number of core lines
 */
#define OCF_CORE_LINE_MAX OCF_MAX_T(uint64_t, OCF_CORE_LINE_BITS)
/**
 * Size of core name
 */
#define OCF_CORE_NAME_SIZE 32
/**
 * Size of persistent core user metadata
 */
#define OCF_CORE_USER_DATA_SIZE 64
/**
 * Minimum value of valid core sequence number
 */
#define OCF_SEQ_NO_MIN 1
/**
 * Maximum value of a valid core sequence number
 */
#define OCF_SEQ_NO_MAX ((1ULL << (sizeof(ocf_core_id_t) * 8)) - 1)
/*
 * Invalid value of core sequence number
 */
#define OCF_SEQ_NO_INVALID 0
/**
 * @}
 */

/**
 * @name Composite volume defines
 * @{
 */
/*
 * Maximum value of a composite volume member id
 */
#define OCF_COMPOSITE_VOLUME_MEMBERS_MAX 16
/*
 * Invalid value of composite volume member
 */
#define OCF_COMPOSITE_VOLUME_MEMBER_ID_INVALID OCF_COMPOSITE_VOLUME_MEMBERS_MAX
/**
 * @}
 */

/**
 * @name Miscellaneous defines
 * @{
 */
#define KiB (1ULL << 10)
#define MiB (1ULL << 20)
#define GiB (1ULL << 30)

#if OCF_CONFIG_DEBUG_STATS == 1
/** Macro which indicates that extended debug statistics shall be on*/
#define OCF_DEBUG_STATS
#endif
/**
 * @}
 */

/**
 * This Enumerator describes OCF cache instance state
 */
typedef enum {
	ocf_cache_state_running = 0,     //!< ocf_cache_state_running
		/*!< OCF is currently running */

	ocf_cache_state_stopping = 1,    //!< ocf_cache_state_stopping
		/*!< OCF cache instance is stopping */

	ocf_cache_state_detached = 2, //!< ocf_cache_state_detached
		/*!< OCF cache instance without caching device attached */

	ocf_cache_state_incomplete = 3, //!< ocf_cache_state_incomplete
		/*!< OCF cache has at least one inactive core */

	ocf_cache_state_standby = 4,     //!< ocf_cache_state_standby
		/*!< OCF cache is currently in standby mode */

	ocf_cache_state_max              //!< ocf_cache_state_max
		/*!< Stopper of cache state enumerator */
} ocf_cache_state_t;

/**
 * This Enumerator describes OCF core instance state
 */
typedef enum {
	ocf_core_state_active = 0,
		/*!< Core is active */

	ocf_core_state_inactive,
		/*!< Core is inactive (not attached) */

	ocf_core_state_max,
		/*!< Stopper of core state enumerator */
} ocf_core_state_t;


/**
 * OCF supported cache modes
 */
typedef enum {
	ocf_cache_mode_wt = 0,
		/*!< Write-through cache mode */

	ocf_cache_mode_wb,
		/*!< Write-back cache mode */

	ocf_cache_mode_wa,
		/*!< Write-around cache mode */

	ocf_cache_mode_pt,
		/*!< Pass-through cache mode */

	ocf_cache_mode_wi,
		/*!< Write invalidate cache mode */

	ocf_cache_mode_wo,
		/*!< Write-only cache mode */

	ocf_cache_mode_max,
		/*!< Stopper of cache mode enumerator */

	ocf_cache_mode_default = ocf_cache_mode_wt,
		/*!< Default cache mode */

	ocf_cache_mode_none = -1,
		/*!< Current cache mode of given cache instance */
} ocf_cache_mode_t;

#define OCF_SEQ_CUTOFF_MIN_THRESHOLD 1
#define OCF_SEQ_CUTOFF_MAX_THRESHOLD 4294841344
#define OCF_SEQ_DETECT_MIN_PROMOTION_COUNT 1
#define OCF_SEQ_DETECT_MAX_PROMOTION_COUNT 65535
#define OCF_SEQ_DETECT_MIN_PROMOTION_THRESHOLD 0
#define OCF_SEQ_DETECT_MAX_PROMOTION_THRESHOLD 4294841344

typedef enum {
	ocf_seq_cutoff_policy_always = 0,
		/*!< Sequential cutoff always on */

	ocf_seq_cutoff_policy_full,
		/*!< Sequential cutoff when occupancy is 100% */

	ocf_seq_cutoff_policy_never,
		/*!< Sequential cutoff disabled */

	ocf_seq_cutoff_policy_max,
		/*!< Stopper of sequential cutoff policy enumerator */

	ocf_seq_cutoff_policy_default = ocf_seq_cutoff_policy_full,
		/*!< Default sequential cutoff policy*/
} ocf_seq_cutoff_policy;

/**
 * Dirty limit policies
 */
typedef enum {
	ocf_dirty_limit_policy_never = 0,
		/*!< Dirty limit disabled */

	ocf_dirty_limit_policy_always,
		/*!< Dirty limit always on */

	ocf_dirty_limit_policy_max,
		/*!< Stopper of dirty limit policy enumerator */

	ocf_dirty_limit_policy_default = ocf_dirty_limit_policy_never,
		/*!< Default dirty limit policy */
} ocf_dirty_limit_policy;

/**
 * Orders of the core checkpoint flush in the core address space
 */
typedef enum {
	ocf_checkpoint_order_sequential = 0,
		/*!< In the order of the core address space */

	ocf_checkpoint_order_spread,
		/*!<
		 * In spans of consecutive core lines, each in a distant part
		 * of the core address space from the previous one
		 */

	ocf_checkpoint_order_max,
		/*!< Stopper of checkpoint order enumerator */

	ocf_checkpoint_order_default = ocf_checkpoint_order_sequential,
		/*!< Default checkpoint order */
} ocf_checkpoint_order;

/**
 * OCF supported promotion policy types
 */
typedef enum {
	ocf_promotion_always = 0,
		/*!< No promotion policy. Cache inserts are not filtered */

	ocf_promotion_nhit,
		/*!< Line can be inserted after N requests for it */

	ocf_promotion_max,
		/*!< Stopper of enumerator */

	ocf_promotion_default = ocf_promotion_always,
		/*!< Default promotion policy */
} ocf_promotion_t;

/**
 * OCF supported Write-Back cleaning policies type
 */
typedef enum {
	ocf_cleaning_nop = 0,
		/*!< Cleaning won't happen in background. Only on eviction or
		 * during cache stop
		 */

	ocf_cleaning_alru,
		/*!< Approximately recently used. Cleaning thread in the
		 * background enabled which cleans dirty data during IO
		 * inactivity.
		 */

	ocf_cleaning_acp,
		/*!< Cleaning algorithm attempts to reduce core device seek
		 * distance. Cleaning thread runs concurrently with I/O.
		 */

	ocf_cleaning_max,
		/*!< Stopper of enumerator */

	ocf_cleaning_default = ocf_cleaning_alru,
		/*!< Default cleaning policy type */
} ocf_cleaning_t;

/**
 * OCF supported cache line sizes in bytes
 */
typedef enum {
	ocf_cache_line_size_none = 0,
		/*!< None */

	ocf_cache_line_size_4 = 4 * KiB,
		/*!< 4 kiB */

	ocf_cache_line_size_8 = 8 * KiB,
		/*!< 8 kiB */

	ocf_cache_line_size_16 = 16 * KiB,
		/*!< 16 kiB */

	ocf_cache_line_size_32 = 32 * KiB,
		/*!< 32 kiB */

	ocf_cache_line_size_64 = 64 * KiB,
		/*!< 64 kiB */

	ocf_cache_line_size_default = ocf_cache_line_size_4,
		/*!< Default cache line size */

	ocf_cache_line_size_min = ocf_cache_line_size_4,
		/*!< Minimum cache line size */

	ocf_cache_line_size_max = ocf_cache_line_size_64,
		/*!< Maximal cache line size */

	ocf_cache_line_size_inf = ~0ULL,
		/*!< Force enum to be 64-bit */
} ocf_cache_line_size_t;

/**
 * @name OCF IO class definitions
 */
/**
 * Maximum numbers of IO classes per cache instance
 */
#define OCF_USER_IO_CLASS_MAX 34
/**
 * Minimum value of a valid IO class ID
 */
#define OCF_IO_CLASS_ID_MIN 0
/**
 * Maximum value of a valid IO class ID
 */
#define OCF_IO_CLASS_ID_MAX (OCF_USER_IO_CLASS_MAX - 1)
/**
 * Invalid value of IO class id
 */
#define OCF_IO_CLASS_INVALID OCF_USER_IO_CLASS_MAX

/** Unclassified IO class ID */
#define OCF_IO_CLASS_UNCLASSIFIED 0
/** Unclassified IO class name */
#define OCF_IO_CLASS_UNCLASSIFIED_NAME "unclassified"
/** Prefetch IO class ID */
#define OCF_IO_CLASS_PREFETCH 33
/** Prefetch IO class name */
#define OCF_IO_CLASS_PREFETCH_NAME "prefetch"

/** Maximum size of the IO class name */
#define OCF_IO_CLASS_NAME_MAX 1024

/** IO class priority which indicates pinning */
#define OCF_IO_CLASS_PRIO_PINNED -1

/** The highest IO class priority  */
#define OCF_IO_CLASS_PRIO_HIGHEST 0

/** The lowest IO class priority */
#define OCF_IO_CLASS_PRIO_LOWEST 255

/** Default IO class priority */
#define OCF_IO_CLASS_PRIO_DEFAULT OCF_IO_CLASS_PRIO_LOWEST
/**
 * @}
 */

/**
 * @name I/O operations
 * @{
 */
#define OCF_READ		0
#define OCF_WRITE		1
/**
 * @}
 */

#define MAX_TRIM_RQ_SIZE	(512 * KiB)

#endif /* __OCF_DEF_H__ */
