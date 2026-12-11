#
# Copyright(c) 2019-2021 Intel Corporation
# Copyright(c) 2024 Huawei Technologies
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

from ctypes import c_uint64, c_uint32, Structure

# Must match ocf_pf_num and ocf_pf_claim_num in ocf/inc/ocf_prefetch.h
PF_ID_NUM = 2
PF_CLAIM_NUM = 5

class _Stat(Structure):
    _fields_ = [("value", c_uint64), ("fraction", c_uint64)]


class OcfStatsReq(Structure):
    _fields_ = [
        ("partial_miss", c_uint64),
        ("full_miss", c_uint64),
        ("total", c_uint64),
        ("pass_through", c_uint64),
    ]


class OcfStatsBlock(Structure):
    _fields_ = [("read", c_uint64), ("write", c_uint64)]


class OcfStatsError(Structure):
    _fields_ = [("read", c_uint32), ("write", c_uint32)]


class OcfStatsDebug(Structure):
    _fields_ = [
        ("read_size", c_uint64 * 12),
        ("write_size", c_uint64 * 12),
        ("read_align", c_uint64 * 4),
        ("write_align", c_uint64 * 4),
    ]


class UsageStats(Structure):
    _fields_ = [
        ("occupancy", _Stat),
        ("free", _Stat),
        ("clean", _Stat),
        ("dirty", _Stat),
    ]


class RequestsStats(Structure):
    _fields_ = [
        ("rd_hits", _Stat),
        ("rd_deferred", _Stat),
        ("rd_partial_misses", _Stat),
        ("rd_full_misses", _Stat),
        ("rd_total", _Stat),
        ("wr_hits", _Stat),
        ("wr_deferred", _Stat),
        ("wr_partial_misses", _Stat),
        ("wr_full_misses", _Stat),
        ("wr_total", _Stat),
        ("rd_pt", _Stat),
        ("wr_pt", _Stat),
        ("serviced", _Stat),
        ("prefetch", _Stat * PF_ID_NUM),
        ("cleaner", _Stat),
        ("user", _Stat),
        ("total", _Stat),
    ]


class BlocksStats(Structure):
    _fields_ = [
        ("core_volume_rd", _Stat),
        ("core_volume_wr", _Stat),
        ("core_volume_total", _Stat),
        ("cache_volume_rd", _Stat),
        ("cache_volume_wr", _Stat),
        ("cache_volume_total", _Stat),
        ("volume_rd", _Stat),
        ("volume_wr", _Stat),
        ("volume_total", _Stat),
        ("pt_rd", _Stat),
        ("pt_wr", _Stat),
        ("pt_total", _Stat),
        ("prefetch_core_rd", _Stat),
        ("prefetch_cache_wr", _Stat),
        ("cleaner_cache_rd", _Stat),
        ("cleaner_core_wr", _Stat),
    ]


class PrefetchPolicyStats(Structure):
    _fields_ = [
        ("core_rd", _Stat),
        ("cache_wr", _Stat),
        ("claimed", _Stat * PF_CLAIM_NUM),
        ("evicted", _Stat),
        ("outstanding", _Stat),
        ("displaced", _Stat),
        ("used_coverage", _Stat),
        ("predicted_coverage", _Stat),
        ("amplification", _Stat),
    ]


class PrefetchStats(Structure):
    _fields_ = [
        ("policy", PrefetchPolicyStats * PF_ID_NUM),
        ("total", PrefetchPolicyStats),
    ]


class ErrorsStats(Structure):
    _fields_ = [
        ("core_volume_rd", _Stat),
        ("core_volume_wr", _Stat),
        ("core_volume_total", _Stat),
        ("cache_volume_rd", _Stat),
        ("cache_volume_wr", _Stat),
        ("cache_volume_total", _Stat),
        ("total", _Stat),
    ]
