#
# Copyright(c) 2019-2022 Intel Corporation
# Copyright(c) 2024-2025 Huawei Technologies
# Copyright(c) 2026 Unvertical
# SPDX-License-Identifier: BSD-3-Clause
#

import logging
from ctypes import (
    c_size_t,
    c_void_p,
    Structure,
    c_int,
    c_uint8,
    c_uint16,
    c_uint32,
    c_uint64,
    c_char,
    c_char_p,
    c_bool,
    cast,
    byref,
    create_string_buffer,
    POINTER,
    CFUNCTYPE,
)
from datetime import timedelta
from threading import Event

from .data import Data
from .io import Io, IoDir
from .queue import Queue
from .shared import Uuid, OcfCompletion, OcfError, SeqCutOffPolicy
from .stats.core import CoreInfo
from .stats.shared import UsageStats, RequestsStats, BlocksStats, ErrorsStats
from .volume import Volume
from ..ocf import OcfLib
from ..utils import Size, struct_to_dict


CHECKPOINT_END = CFUNCTYPE(None, c_void_p, c_void_p, c_int)


class CoreCheckpoint:
    """Core checkpoint request: ocf_core_checkpoint() and its completion."""

    def __init__(self, core, duration=0):
        self.done = Event()
        self.error = None
        self._end = CHECKPOINT_END(self._complete)
        status = lib.ocf_core_checkpoint(core.handle, duration, self._end, None)
        if status:
            raise OcfError("Couldn't start core checkpoint", status)

    def _complete(self, core, priv, error):
        self.error = error
        self.done.set()

    def wait(self, timeout=None):
        assert self.done.wait(timeout), "Core checkpoint not completed"
        return self.error


class UserMetadata(Structure):
    _fields_ = [("data", c_void_p), ("size", c_size_t)]


class CoreConfig(Structure):
    MAX_CORE_NAME_SIZE = 32
    _fields_ = [
        ("_name", c_char * MAX_CORE_NAME_SIZE),
        ("_uuid", Uuid),
        ("_volume_type", c_uint8),
        ("_volume_params", c_void_p),
        ("_try_add", c_bool),
        ("_seq_cutoff_threshold", c_uint32),
        ("_seq_detect_promotion_count", c_uint32),
        ("_seq_detect_promotion_threshold", c_uint32),
        ("_user_metadata", UserMetadata),
    ]


class Core:
    DEFAULT_ID = 4096
    DEFAULT_SEQ_CUTOFF_THRESHOLD = 1024 * 1024
    DEFAULT_SEQ_DETECT_PROMOTION_COUNT = 8
    DEFAULT_SEQ_DETECT_PROMOTION_THRESHOLD = 0

    def __init__(
        self,
        device: Volume,
        name: str = "core",
        seq_cutoff_threshold: int = DEFAULT_SEQ_CUTOFF_THRESHOLD,
        seq_detect_promotion_count: int = DEFAULT_SEQ_DETECT_PROMOTION_COUNT,
        seq_detect_promotion_threshold: int = DEFAULT_SEQ_DETECT_PROMOTION_THRESHOLD,
    ):
        self.cache = None
        self.device = device
        self.name = name
        self.seq_cutoff_threshold = seq_cutoff_threshold
        self.seq_detect_promotion_count = seq_detect_promotion_count
        self.seq_detect_promotion_threshold = seq_detect_promotion_threshold

        self.handle = c_void_p()

    @classmethod
    def using_device(cls, device, **kwargs):
        c = cls(device=device, **kwargs)

        return c

    def get_config(self):
        cfg = CoreConfig(
            _uuid=Uuid(
                _data=cast(create_string_buffer(self.device.uuid.encode("ascii")), c_char_p,),
                _size=len(self.device.uuid) + 1,
            ),
            _name=self.name.encode("ascii"),
            _volume_type=self.device.type_id,
            _try_add=False,
            _seq_cutoff_threshold=self.seq_cutoff_threshold,
            _seq_detect_promotion_count=self.seq_detect_promotion_count,
            _seq_detect_promotion_threshold=self.seq_detect_promotion_threshold,
            _user_metadata=UserMetadata(_data=None, _size=0),
        )

        return cfg

    def get_handle(self):
        return self.handle

    def get_front_volume(self):
        return Volume.get_instance(self.get_c_front_volume())

    def get_c_front_volume(self):
        return lib.ocf_core_get_front_volume(self.handle)

    def get_volume(self):
        return Volume.get_instance(self.get_c_volume())

    def get_c_volume(self):
        return lib.ocf_core_get_volume(self.handle)

    def get_default_queue(self):
        return self.cache.get_default_queue()

    def get_stats(self):
        core_info = CoreInfo()
        usage = UsageStats()
        req = RequestsStats()
        blocks = BlocksStats()
        errors = ErrorsStats()

        self.cache.read_lock()
        status = self.cache.owner.lib.ocf_stats_collect_core(
            self.handle, byref(usage), byref(req), byref(blocks), byref(errors)
        )
        if status:
            self.cache.read_unlock()
            raise OcfError("Failed collecting core stats", status)

        status = self.cache.owner.lib.ocf_core_get_info(self.handle, byref(core_info))
        if status:
            self.cache.read_unlock()
            raise OcfError("Failed getting core stats", status)

        self.cache.read_unlock()
        return {
            "size": Size(core_info.core_size_bytes),
            "dirty_for": timedelta(seconds=core_info.dirty_for),
            "seq_cutoff_policy": SeqCutOffPolicy(core_info.seq_cutoff_policy),
            "seq_cutoff_threshold": core_info.seq_cutoff_threshold,
            "usage": struct_to_dict(usage),
            "req": struct_to_dict(req),
            "blocks": struct_to_dict(blocks),
            "errors": struct_to_dict(errors),
        }

    def get_ioclass_stats(self, io_class_id):
        usage = UsageStats()
        req = RequestsStats()
        blocks = BlocksStats()

        self.cache.read_lock()
        status = self.cache.owner.lib.ocf_stats_collect_part_core(
            self.handle, io_class_id, byref(usage), byref(req), byref(blocks)
        )
        self.cache.read_unlock()

        if status:
            raise OcfError(f"Failed to retrieve core ioclass {io_class_id} stats", status)

        return {
            "usage": struct_to_dict(usage),
            "req": struct_to_dict(req),
            "blocks": struct_to_dict(blocks),
        }

    def set_seq_cut_off_policy(self, policy: SeqCutOffPolicy):
        self.cache.write_lock()

        status = self.cache.owner.lib.ocf_mngt_core_set_seq_cutoff_policy(self.handle, policy)
        self.cache.write_unlock()
        if status:
            raise OcfError("Error setting core seq cut off policy", status)

    def set_seq_cut_off_threshold(self, threshold):
        self.cache.write_lock()

        status = self.cache.owner.lib.ocf_mngt_core_set_seq_cutoff_threshold(self.handle, threshold)
        self.cache.write_unlock()
        if status:
            raise OcfError("Error setting core seq cut off policy threshold", status)

    def set_seq_detect_promotion_count(self, count):
        self.cache.write_lock()

        status = self.cache.owner.lib.ocf_mngt_core_set_seq_detect_promotion_count(
            self.handle, count
        )
        self.cache.write_unlock()
        if status:
            raise OcfError("Error setting seq detect promotion count", status)

    def flush(self):
        self.cache.write_lock()

        c = OcfCompletion([("core", c_void_p), ("priv", c_void_p), ("error", c_int)])
        self.cache.owner.lib.ocf_mngt_core_flush(self.handle, False, c, None)
        c.wait()
        self.cache.write_unlock()

        if c.results["error"]:
            raise OcfError("Couldn't flush cache", c.results["error"])

    def detach(self):
        self.cache.write_lock()

        c = OcfCompletion([("core", c_void_p), ("priv", c_void_p), ("error", c_int)])
        self.cache.owner.lib.ocf_mngt_cache_detach_core(self.handle, c, None)
        c.wait()
        self.cache.write_unlock()

        if c.results["error"]:
            raise OcfError("Couldn't detach core", c.results["error"])

    def reset_stats(self):
        lib.ocf_core_stats_initialize(self.handle)

    def checkpoint(self, duration=0):
        return CoreCheckpoint(self, duration)

    def set_no_dirty(self, no_dirty: bool):
        self.cache.owner.lib.ocf_mngt_core_set_no_dirty(self.handle, no_dirty)


lib = OcfLib.getInstance()
lib.ocf_core_get_uuid_wrapper.restype = POINTER(Uuid)
lib.ocf_core_get_uuid_wrapper.argtypes = [c_void_p]
lib.ocf_core_get_volume.argtypes = [c_void_p]
lib.ocf_core_get_volume.restype = c_void_p
lib.ocf_core_get_front_volume.argtypes = [c_void_p]
lib.ocf_core_get_front_volume.restype = c_void_p
lib.ocf_mngt_core_set_seq_cutoff_policy.argtypes = [c_void_p, c_uint32]
lib.ocf_mngt_core_set_seq_cutoff_policy.restype = c_int
lib.ocf_mngt_core_set_seq_cutoff_threshold.argtypes = [c_void_p, c_uint32]
lib.ocf_mngt_core_set_seq_cutoff_threshold.restype = c_int
lib.ocf_mngt_core_set_seq_detect_promotion_count.argtypes = [c_void_p, c_uint32]
lib.ocf_mngt_core_set_seq_detect_promotion_count.restype = c_int
lib.ocf_stats_collect_core.argtypes = [c_void_p, c_void_p, c_void_p, c_void_p, c_void_p]
lib.ocf_stats_collect_core.restype = c_int
lib.ocf_stats_collect_part_core.argtypes = [c_void_p, c_uint16, c_void_p, c_void_p, c_void_p]
lib.ocf_stats_collect_part_core.restype = c_int
lib.ocf_core_get_info.argtypes = [c_void_p, c_void_p]
lib.ocf_core_get_info.restype = c_int
lib.ocf_core_stats_initialize.argtypes = [c_void_p]
lib.ocf_core_stats_initialize.restype = c_void_p
lib.ocf_mngt_core_flush.argtypes = [c_void_p, c_bool, c_void_p, c_void_p]
lib.ocf_mngt_core_flush.restype = c_void_p
lib.ocf_mngt_cache_detach_core.argtypes = [c_void_p, c_void_p, c_void_p]
lib.ocf_mngt_cache_detach_core.restype = c_void_p
lib.ocf_core_checkpoint.argtypes = [c_void_p, c_uint32, CHECKPOINT_END, c_void_p]
lib.ocf_core_checkpoint.restype = c_int
lib.ocf_mngt_core_set_no_dirty.argtypes = [c_void_p, c_bool]
lib.ocf_mngt_core_set_no_dirty.restype = None
