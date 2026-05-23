#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import base64
import binascii
import hashlib
import hmac
import http.cookiejar
import json
import os
import subprocess
import struct
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from zoneinfo import ZoneInfo

import requests

from credential_db import CredentialDB, credential_db_path, data_dir_path

HERE = Path(__file__).resolve().parent
CONFIG_PATH = HERE / "config.json"
DATA_DIR = data_dir_path(CONFIG_PATH)
BACKUP_ROOT = DATA_DIR / "priority-sync-backups"
REPORT_ROOT = DATA_DIR / "priority-sync-reports"
LOG_ROOT = HERE / "logs"
DEFAULT_CPAMANAGER_BASE = "http://127.0.0.1:8765"
DEFAULT_NOTIFY_SCRIPT = Path("/home/lianghao/backups/cpa/cpa-send-openclaw-tg.sh")
MANIFEST_VERSION = 1
DATE_FMT = "%Y-%m-%d %H:%M"
SHANGHAI_TZ = ZoneInfo("Asia/Shanghai")
DAY_BUCKETS = tuple(f"d{i}" for i in range(7))
PRIORITY_GROUP_ORDER = list(DAY_BUCKETS) + ["reset_at_missing", "reset_at_missing_injected", "quota_exhausted", "invalid_401"]
PRIORITY_GROUP_RANK = {group: index for index, group in enumerate(PRIORITY_GROUP_ORDER)}
HEALTHY_DAY_BASE = 10_000_000
HEALTHY_DAY_STEP = 100_000
RESET_MISSING_PRIORITY = HEALTHY_DAY_BASE - (len(DAY_BUCKETS) * HEALTHY_DAY_STEP)
# 额度耗尽账号必须沉到底部；不要和正常 D 桶只差一档，否则在高并发/高冷却场景下仍会频繁被选中。
QUOTA_PRIORITY = 1_000
PRIORITY_DETAIL_MAX_OFFSET = HEALTHY_DAY_STEP - 1
SECONDS_PER_DAY = 24 * 60 * 60
# 健康账号按 reset/更新时间排序后，再按数量分轮询桶。
# 目标是每个精确 priority 至少有一批账号一起分担火力，避免 CPA 因同优先级太少而反复打同一凭证。
DEFAULT_PRIORITY_RESET_WINDOW_MINUTES = 240
# 数量桶默认 50~100 个账号一档；总量小时自动收缩，总量大时最多按 100 个一档继续向后分桶。
DEFAULT_PRIORITY_ADAPTIVE_ROTATION_ENABLED = True
DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE = 50
DEFAULT_PRIORITY_ROTATION_BUCKET_MAX_SIZE = 100
DEFAULT_PRIORITY_ROTATION_TARGET_BUCKETS = len(DAY_BUCKETS)
# 发现层可直接参与数量分桶；仅在关闭 adaptive rotation 时才走旧的 D 桶尾部注入逻辑。
DEFAULT_PRIORITY_DISCOVERY_INJECTION_ENABLED = True
DEFAULT_PRIORITY_DISCOVERY_INJECTION_RATIO_PERCENT = 10
DEFAULT_PRIORITY_DISCOVERY_INJECTION_MIN_PER_BUCKET = 50
DEFAULT_PRIORITY_DISCOVERY_INJECTION_MAX_PER_BUCKET = 100
DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET = 1
DEFAULT_PRIORITY_DISCOVERY_INJECTION_ROTATION_DAYS = 21
DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_ENABLED = True
DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_AFTER_HOURS = 24
DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_MAX_DAYS = len(DAY_BUCKETS) - 1
DEFAULT_PRIORITY_WRITE_LIMIT_ENABLED = True
DEFAULT_PRIORITY_WRITE_LIMIT_PER_DAY = 2
DEFAULT_PRIORITY_WRITE_LIMIT_WINDOW_HOURS = 24
REVIEW_401_OBSERVE_SECONDS = 24 * 60 * 60
REVIEW_401_OBSERVE_SUCCESS_REQUIRED = 2
REVIEW_401_OBSERVE_STATUS = "observing"
REVIEW_401_STABLE_STATUS = "stable"


class SyncError(RuntimeError):
    pass


@dataclass
class CredentialPlan:
    panel_id: str
    panel_name: str
    base_url: str
    token: str
    name: str
    account: str
    classification: str
    current_disabled: bool
    desired_disabled: bool
    current_priority: Optional[int]
    desired_priority: int
    current_reset_at: Optional[int]
    primary_reset_at: Optional[int]
    individual_reset_at: Optional[int]
    primary_used_percent: Optional[float]
    individual_used_percent: Optional[float]
    reason: str
    priority_group: str = ""
    row_key: str = ""
    priority_bias: int = 0
    discovery_injected: bool = False
    discovery_bucket: str = ""
    discovery_slot: int = 0
    discovery_injected_at: int = 0
    discovery_cooldown_days: int = 0
    discovery_cooldown_bucket: str = ""
    discovery_cooldown_applied: bool = False
    previous_discovery_bucket: str = ""
    first_seen_at: int = 0
    last_seen_at: int = 0
    updated_at: int = 0
    last_priority_applied_at: int = 0

    @property
    def needs_priority_update(self) -> bool:
        return self.current_priority != self.desired_priority

    @property
    def needs_status_update(self) -> bool:
        return bool(self.current_disabled) != bool(self.desired_disabled)

    @property
    def needs_change(self) -> bool:
        return self.needs_priority_update or self.needs_status_update


def load_json(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def normalize_totp_secret(raw: str) -> bytes:
    text = "".join(ch for ch in str(raw or "").strip().upper() if ch not in " \t\r\n-")
    if not text:
        raise SyncError("web_totp_secret 为空")
    padded = text + ("=" * ((8 - (len(text) % 8)) % 8))
    try:
        return base64.b32decode(padded, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise SyncError(f"web_totp_secret 非法: {exc}") from exc


def generate_totp(secret: str, now_ts: Optional[int] = None, step: int = 30, digits: int = 6) -> str:
    secret_bytes = normalize_totp_secret(secret)
    now = int(time.time() if now_ts is None else now_ts)
    counter = max(0, now // step)
    message = struct.pack(">Q", counter)
    digest = hmac.new(secret_bytes, message, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(truncated % (10**digits)).zfill(digits)


def parse_priority_from_json(raw_text: str) -> Optional[int]:
    try:
        data = json.loads(raw_text)
    except Exception:
        return None
    raw = data.get("priority")
    if raw is None:
        return None
    try:
        return int(raw)
    except Exception:
        return None


def optional_int(value) -> Optional[int]:
    if value in ("", None):
        return None
    try:
        return int(value)
    except Exception:
        return None


def optional_float(value) -> Optional[float]:
    if value in ("", None):
        return None
    try:
        return float(value)
    except Exception:
        return None


def parse_reset_at_from_text(text: str) -> Optional[int]:
    marker = "重置:"
    raw = str(text or "")
    idx = raw.find(marker)
    if idx < 0:
        return None
    candidate = raw[idx + len(marker) :].strip()
    if "|" in candidate:
        candidate = candidate.split("|", 1)[0].strip()
    if not candidate:
        return None
    try:
        dt = datetime.strptime(candidate, DATE_FMT)
    except Exception:
        return None
    return int(dt.replace(tzinfo=SHANGHAI_TZ).timestamp())


def empty_priority_group_counts() -> Dict[str, int]:
    return {key: 0 for key in PRIORITY_GROUP_ORDER}


def priority_for_group(group: str) -> int:
    if group in DAY_BUCKETS:
        return HEALTHY_DAY_BASE - (DAY_BUCKETS.index(group) * HEALTHY_DAY_STEP)
    if group == "reset_at_missing":
        return RESET_MISSING_PRIORITY
    if group == "quota_exhausted":
        return QUOTA_PRIORITY
    return 0


def priority_group_from_value(value: Optional[int]) -> str:
    try:
        desired = int(value if value is not None else 0)
    except Exception:
        return ""
    for bucket in DAY_BUCKETS:
        ceiling = priority_for_group(bucket)
        floor = ceiling - PRIORITY_DETAIL_MAX_OFFSET
        if floor <= desired <= ceiling:
            return bucket
    if desired == RESET_MISSING_PRIORITY:
        return "reset_at_missing"
    if desired == QUOTA_PRIORITY:
        return "quota_exhausted"
    return ""


def injected_bucket_from_priority(group: str, value: Optional[int]) -> str:
    if str(group or "").strip() != "reset_at_missing":
        return ""
    try:
        desired = int(value if value is not None else 0)
    except Exception:
        desired = 0
    if desired <= RESET_MISSING_PRIORITY:
        return ""
    bucket = priority_group_from_value(desired)
    return bucket if bucket in DAY_BUCKETS else ""


def normalize_priority_biases(value) -> Dict[str, int]:
    if not isinstance(value, dict):
        return {}
    out: Dict[str, int] = {}
    for raw_key, raw_value in value.items():
        key = str(raw_key or "").strip()
        if not key:
            continue
        try:
            bias = int(raw_value)
        except Exception:
            continue
        out[key] = max(-PRIORITY_DETAIL_MAX_OFFSET, min(PRIORITY_DETAIL_MAX_OFFSET, bias))
    return out


def resolve_priority_bias(bias_map: Dict[str, int], name: str, account: str) -> int:
    for key in (str(name or "").strip(), str(account or "").strip()):
        if key and key in bias_map:
            return int(bias_map[key])
    return 0


def priority_offset_from_reset_at(reset_at: Optional[int]) -> int:
    if reset_at is None:
        return 0
    try:
        target_dt = datetime.fromtimestamp(int(reset_at), SHANGHAI_TZ)
    except Exception:
        return 0
    seconds_of_day = (
        target_dt.hour * 3600
        + target_dt.minute * 60
        + target_dt.second
    )
    scaled = int((seconds_of_day * PRIORITY_DETAIL_MAX_OFFSET) / max(1, SECONDS_PER_DAY - 1))
    return max(0, min(PRIORITY_DETAIL_MAX_OFFSET, scaled))


def normalize_priority_reset_window_minutes(value, default: int = DEFAULT_PRIORITY_RESET_WINDOW_MINUTES) -> int:
    try:
        minutes = int(value)
    except Exception:
        minutes = int(default)
    if minutes <= 0:
        minutes = int(default)
    return max(1, min(24 * 60, minutes))


def priority_windowed_offset_from_reset_at(reset_at: Optional[int], window_minutes: int = DEFAULT_PRIORITY_RESET_WINDOW_MINUTES) -> int:
    if reset_at is None:
        return 0
    try:
        target_dt = datetime.fromtimestamp(int(reset_at), SHANGHAI_TZ)
    except Exception:
        return 0
    window_seconds = normalize_priority_reset_window_minutes(window_minutes) * 60
    seconds_of_day = target_dt.hour * 3600 + target_dt.minute * 60 + target_dt.second
    window_start = (seconds_of_day // max(60, window_seconds)) * max(60, window_seconds)
    scaled = int((window_start * PRIORITY_DETAIL_MAX_OFFSET) / max(1, SECONDS_PER_DAY - 1))
    return max(0, min(PRIORITY_DETAIL_MAX_OFFSET, scaled))


def bool_config(value, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value in (None, ""):
        return bool(default)
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def int_config(value, default: int, lo: Optional[int] = None, hi: Optional[int] = None) -> int:
    try:
        out = int(value)
    except Exception:
        out = int(default)
    if lo is not None:
        out = max(int(lo), out)
    if hi is not None:
        out = min(int(hi), out)
    return out


def normalize_priority_adaptive_rotation_config(config: dict) -> dict:
    config = config or {}
    min_size = int_config(
        config.get("priority_rotation_bucket_min_size", config.get("rotation_bucket_min_size", config.get("min_size"))),
        DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE,
        1,
        10000,
    )
    max_size = int_config(
        config.get("priority_rotation_bucket_max_size", config.get("rotation_bucket_max_size", config.get("max_size"))),
        DEFAULT_PRIORITY_ROTATION_BUCKET_MAX_SIZE,
        1,
        10000,
    )
    if max_size < min_size:
        max_size = min_size
    return {
        "enabled": bool_config(
            config.get("priority_adaptive_rotation_enabled", config.get("adaptive_rotation_enabled", config.get("enabled"))),
            DEFAULT_PRIORITY_ADAPTIVE_ROTATION_ENABLED,
        ),
        "min_size": min_size,
        "max_size": max_size,
        "target_buckets": int_config(
            config.get("priority_rotation_target_buckets", config.get("rotation_target_buckets", config.get("target_buckets"))),
            DEFAULT_PRIORITY_ROTATION_TARGET_BUCKETS,
            1,
            1000,
        ),
    }


def normalize_priority_discovery_cooldown_config(config: dict) -> dict:
    config = config or {}
    return {
        "enabled": bool_config(
            config.get("priority_discovery_cooldown_enabled", config.get("discovery_cooldown_enabled", config.get("enabled"))),
            DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_ENABLED,
        ),
        "after_hours": int_config(
            config.get("priority_discovery_cooldown_after_hours", config.get("discovery_cooldown_after_hours", config.get("after_hours"))),
            DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_AFTER_HOURS,
            1,
            24 * 30,
        ),
        "max_days": int_config(
            config.get("priority_discovery_cooldown_max_days", config.get("discovery_cooldown_max_days", config.get("max_days"))),
            DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_MAX_DAYS,
            0,
            365,
        ),
    }


def priority_rotation_bucket_size(total: int, config: dict) -> int:
    total = int_config(total, 0, 0, 10 ** 9)
    if total <= 0:
        return 0
    bucket_count = priority_rotation_bucket_count(total, config)
    if bucket_count <= 0:
        return 0
    return (total + bucket_count - 1) // bucket_count


def priority_rotation_bucket_count(total: int, config: dict) -> int:
    total = int_config(total, 0, 0, 10 ** 9)
    if total <= 0:
        return 0
    cfg = normalize_priority_adaptive_rotation_config(config)
    min_size = int(cfg["min_size"])
    max_size = int(cfg["max_size"])
    if total <= min_size:
        return 1
    min_bucket_count = (total + max_size - 1) // max_size
    max_bucket_count = max(1, total // min_size)
    target_count = min(int(cfg["target_buckets"]), max_bucket_count)
    return max(min_bucket_count, target_count)


def priority_rotation_group_for_index(bucket_index: int) -> str:
    idx = int_config(bucket_index, 0, 0, 10 ** 9)
    if idx < len(DAY_BUCKETS):
        return DAY_BUCKETS[idx]
    return DAY_BUCKETS[-1]


def priority_rotation_priority_for_index(bucket_index: int) -> int:
    idx = int_config(bucket_index, 0, 0, 10 ** 9)
    if idx < len(DAY_BUCKETS):
        return priority_for_group(DAY_BUCKETS[idx])
    overflow = idx - (len(DAY_BUCKETS) - 1)
    return max(RESET_MISSING_PRIORITY + 1, priority_for_group(DAY_BUCKETS[-1]) - overflow)


def priority_rotation_sort_key(item: CredentialPlan) -> tuple:
    candidates = [
        int(ts)
        for ts in (item.current_reset_at, item.primary_reset_at, item.individual_reset_at)
        if ts is not None and int_config(ts, 0, 0, 10 ** 10) > 0
    ]
    sort_at = min(candidates) if candidates else 0
    if sort_at <= 0:
        sort_at = (
            int_config(item.updated_at, 0, 0, 10 ** 10)
            or int_config(item.last_seen_at, 0, 0, 10 ** 10)
            or int_config(item.first_seen_at, 0, 0, 10 ** 10)
        )
    return (
        sort_at if sort_at > 0 else 10 ** 10,
        int_config(item.last_priority_applied_at, 0, 0, 10 ** 10),
        str(item.name or ""),
        str(item.account or ""),
    )


def discovery_cooldown_anchor(item: CredentialPlan, now_ts: Optional[int] = None) -> int:
    now_ts = int_config(now_ts if now_ts is not None else int(time.time()), int(time.time()), 0, 10 ** 10)
    stored = int_config(item.discovery_injected_at, 0, 0, 10 ** 10)
    if stored > 0:
        return min(stored, now_ts)
    if item.previous_discovery_bucket in DAY_BUCKETS:
        for ts in (item.last_priority_applied_at, item.updated_at, item.last_seen_at, item.first_seen_at):
            value = int_config(ts, 0, 0, 10 ** 10)
            if value > 0:
                return min(value, now_ts)
    return now_ts


def discovery_cooldown_days(item: CredentialPlan, config: dict, now_ts: Optional[int] = None) -> int:
    cfg = normalize_priority_discovery_cooldown_config(config)
    if not cfg["enabled"]:
        return 0
    now_ts = int_config(now_ts if now_ts is not None else int(time.time()), int(time.time()), 0, 10 ** 10)
    anchor = discovery_cooldown_anchor(item, now_ts)
    age_seconds = max(0, now_ts - anchor)
    after_seconds = max(1, int(cfg["after_hours"]) * 3600)
    days = age_seconds // after_seconds
    return max(0, min(int(cfg["max_days"]), int(days)))


def discovery_cooldown_index(item: CredentialPlan, base_bucket_index: int, bucket_count: int, config: dict, now_ts: Optional[int] = None) -> int:
    now_ts = int_config(now_ts if now_ts is not None else int(time.time()), int(time.time()), 0, 10 ** 10)
    base_idx = int_config(base_bucket_index, 0, 0, 10 ** 9)
    anchor = discovery_cooldown_anchor(item, now_ts)
    item.discovery_injected_at = int(anchor)
    days = discovery_cooldown_days(item, config, now_ts)
    max_index = max(int_config(bucket_count, 1, 1, 10 ** 9) - 1, len(DAY_BUCKETS) - 1)
    target_idx = min(max_index, base_idx + int(days))
    item.discovery_cooldown_days = int(days)
    item.discovery_cooldown_bucket = priority_rotation_group_for_index(target_idx) if days > 0 else ""
    item.discovery_cooldown_applied = bool(days > 0 and target_idx > base_idx)
    return target_idx


def apply_priority_adaptive_rotation(records: List[CredentialPlan], config: dict) -> dict:
    cfg = normalize_priority_adaptive_rotation_config(config)
    if not cfg["enabled"] or not records:
        return {"enabled": bool(cfg["enabled"]), "bucket_size": 0, "bucket_count": 0, "healthy_known": 0}
    healthy = [
        item for item in records
        if item.priority_group in DAY_BUCKETS
        or (
            item.priority_group == "reset_at_missing"
            and item.classification == "reset_at_missing"
            and not item.current_disabled
            and not item.desired_disabled
        )
    ]
    total = len(healthy)
    bucket_size = priority_rotation_bucket_size(total, config)
    bucket_count = priority_rotation_bucket_count(total, config)
    if total <= 0 or bucket_size <= 0 or bucket_count <= 0:
        return {"enabled": True, "bucket_size": 0, "bucket_count": 0, "healthy_known": total}
    now_ts = int(time.time())
    healthy.sort(key=priority_rotation_sort_key)
    for index, item in enumerate(healthy):
        bucket_index = min(bucket_count - 1, (index * bucket_count) // total)
        if item.priority_group == "reset_at_missing":
            bucket_index = discovery_cooldown_index(item, bucket_index, bucket_count, config, now_ts)
        group = priority_rotation_group_for_index(bucket_index)
        if item.priority_group == "reset_at_missing":
            item.discovery_injected = True
            item.discovery_bucket = group
            item.discovery_slot = 0
        else:
            item.priority_group = group
            item.discovery_injected_at = 0
            item.discovery_cooldown_days = 0
            item.discovery_cooldown_bucket = ""
            item.discovery_cooldown_applied = False
        item.desired_priority = priority_rotation_priority_for_index(bucket_index)
    for item in records:
        if not (item.priority_group == "reset_at_missing" and item.discovery_injected):
            item.discovery_injected_at = 0
            item.discovery_cooldown_days = 0
            item.discovery_cooldown_bucket = ""
            item.discovery_cooldown_applied = False
    return {
        "enabled": True,
        "bucket_size": bucket_size,
        "bucket_count": bucket_count,
        "healthy_known": total,
    }


def normalize_priority_discovery_injection_config(config: dict) -> dict:
    config = config or {}
    return {
        "enabled": bool_config(
            config.get("priority_discovery_injection_enabled", config.get("enabled")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_ENABLED,
        ),
        "ratio_percent": int_config(
            config.get("priority_discovery_injection_ratio_percent", config.get("ratio_percent")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_RATIO_PERCENT,
            0,
            100,
        ),
        "min_per_bucket": int_config(
            config.get("priority_discovery_injection_min_per_bucket", config.get("min_per_bucket")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_MIN_PER_BUCKET,
            0,
            1000,
        ),
        "max_per_bucket": int_config(
            config.get("priority_discovery_injection_max_per_bucket", config.get("max_per_bucket")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_MAX_PER_BUCKET,
            0,
            1000,
        ),
        "slots_per_bucket": int_config(
            config.get("priority_discovery_injection_slots_per_bucket", config.get("slots_per_bucket")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET,
            1,
            16,
        ),
        "rotation_days": int_config(
            config.get("priority_discovery_injection_rotation_days", config.get("rotation_days")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_ROTATION_DAYS,
            1,
            365,
        ),
    }


def priority_discovery_hash(panel_id: str, name: str, account: str = "") -> int:
    raw = f"{str(panel_id or '').strip()}\n{str(name or '').strip()}\n{str(account or '').strip()}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big", signed=False)


def priority_discovery_slot_priority(bucket: str, slot_index: int = 0, slots_per_bucket: int = DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET) -> int:
    if bucket not in DAY_BUCKETS:
        return RESET_MISSING_PRIORITY
    slots = int_config(slots_per_bucket, DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET, 1, 16)
    slot = int_config(slot_index, 0, 0, slots - 1)
    next_floor = HEALTHY_DAY_BASE - ((DAY_BUCKETS.index(bucket) + 1) * HEALTHY_DAY_STEP)
    return int(next_floor + max(1, slots - slot))


def apply_priority_discovery_injection(records: List[CredentialPlan], config: dict) -> dict:
    cfg = normalize_priority_discovery_injection_config(config)
    if not records:
        return {"enabled": bool(cfg["enabled"]), "injected": 0, "by_bucket": {}}
    if not cfg["enabled"] or cfg["max_per_bucket"] <= 0:
        for item in records:
            item.discovery_injected_at = 0
            item.discovery_cooldown_days = 0
            item.discovery_cooldown_bucket = ""
            item.discovery_cooldown_applied = False
        return {"enabled": bool(cfg["enabled"]), "injected": 0, "by_bucket": {}}

    known_counts = {bucket: 0 for bucket in DAY_BUCKETS}
    known_total = 0
    candidates: List[Tuple[int, CredentialPlan]] = []
    for item in records:
        if item.priority_group in known_counts:
            known_counts[item.priority_group] += 1
            known_total += 1
            continue
        if item.priority_group != "reset_at_missing":
            continue
        if item.classification != "reset_at_missing" or item.current_disabled or item.desired_disabled:
            continue
        digest = priority_discovery_hash(item.panel_id, item.name, item.account)
        candidates.append((digest, item))

    injected = 0
    by_bucket = {bucket: 0 for bucket in DAY_BUCKETS}
    if not candidates:
        for item in records:
            item.discovery_injected_at = 0
            item.discovery_cooldown_days = 0
            item.discovery_cooldown_bucket = ""
            item.discovery_cooldown_applied = False
        return {"enabled": True, "injected": 0, "by_bucket": by_bucket}

    ratio_cap = (known_total * int(cfg["ratio_percent"]) + 99) // 100 if known_total > 0 else 0
    rotation_cap = (len(candidates) + int(cfg["rotation_days"]) - 1) // int(cfg["rotation_days"])
    peer_bucket_size = priority_rotation_bucket_size(max(known_total + len(candidates), len(candidates)), config)
    if peer_bucket_size <= 0:
        peer_bucket_size = max(1, int(cfg["min_per_bucket"]) or len(candidates))
    cap = max(int(cfg["min_per_bucket"]), ratio_cap, rotation_cap, peer_bucket_size)
    cap = min(int(cfg["max_per_bucket"]), cap, len(candidates))
    if cap < len(candidates) and cap > peer_bucket_size and peer_bucket_size > 0:
        cap = max(peer_bucket_size, (cap // peer_bucket_size) * peer_bucket_size)
    if cap <= 0:
        for item in records:
            item.discovery_injected_at = 0
            item.discovery_cooldown_days = 0
            item.discovery_cooldown_bucket = ""
            item.discovery_cooldown_applied = False
        return {"enabled": True, "injected": 0, "by_bucket": by_bucket}

    # CLI plan has no reliable last-applied timestamp; stable hash keeps distribution deterministic.
    candidates.sort(key=lambda x: x[0])
    known_bucket_count = (known_total + peer_bucket_size - 1) // peer_bucket_size if known_total > 0 else 0
    slots = int(cfg["slots_per_bucket"])
    now_ts = int(time.time())
    for index, (digest, item) in enumerate(candidates[:cap]):
        discovery_block = index // max(1, peer_bucket_size)
        target_index = discovery_block if known_bucket_count <= 0 else min(discovery_block, max(0, known_bucket_count - 1))
        target_index = discovery_cooldown_index(item, target_index, max(known_bucket_count, 1), config, now_ts)
        bucket = priority_rotation_group_for_index(target_index)
        slot = 0 if slots <= 1 else digest % slots
        item.desired_priority = priority_discovery_slot_priority(bucket, slot, slots)
        item.discovery_injected = True
        item.discovery_bucket = bucket
        item.discovery_slot = int(slot)
        injected += 1
        by_bucket[bucket] = int(by_bucket.get(bucket) or 0) + 1
    for item in records:
        if not (item.priority_group == "reset_at_missing" and item.discovery_injected):
            item.discovery_injected_at = 0
            item.discovery_cooldown_days = 0
            item.discovery_cooldown_bucket = ""
            item.discovery_cooldown_applied = False
    return {"enabled": True, "injected": injected, "by_bucket": by_bucket}


def priority_scale_offset(raw_offset: int, max_offset: int) -> int:
    raw = max(0, min(PRIORITY_DETAIL_MAX_OFFSET, int(raw_offset or 0)))
    limit = max(0, min(PRIORITY_DETAIL_MAX_OFFSET, int(max_offset or 0)))
    if limit <= 0:
        return 0
    return int((raw * limit) / max(1, PRIORITY_DETAIL_MAX_OFFSET))


def credential_membership_tier(name: str = "", account: str = "", *extra_texts) -> str:
    parts = [
        str(name or "").strip().lower(),
        str(account or "").strip().lower(),
    ]
    parts.extend(str(text or "").strip().lower() for text in extra_texts if str(text or "").strip())
    text = " ".join(parts)
    if not text:
        return "unknown"
    if any(marker in text for marker in ("-team.json", '"plan_type":"team"', '"chatgpt_plan_type":"team"', '"workspace":"team"')):
        return "team"
    if any(marker in text for marker in ("-pro.json", '"plan_type":"pro"', '"chatgpt_plan_type":"pro"')):
        return "pro"
    if any(marker in text for marker in ("-plus.json", '"plan_type":"plus"', '"chatgpt_plan_type":"plus"', '"plan_type":"paid"', '"chatgpt_plan_type":"paid"')):
        return "plus"
    if any(marker in text for marker in ('"plan_type":"free"', '"chatgpt_plan_type":"free"', "-free.json")):
        return "free"
    return "other"


def healthy_priority_offset(item: CredentialPlan) -> int:
    tier = credential_membership_tier(item.name, item.account, item.reason)
    tier_slots = {
        "pro": 0,
        "plus": 1,
        "other": 2,
        "team": 3,
        "free": 4,
        "unknown": 4,
    }
    class_offset = int(tier_slots.get(tier, tier_slots["unknown"]) * 20_000)
    detail_budget = 19_999
    if tier == "team":
        detail = 0
        if item.primary_used_percent is not None:
            detail += max(0, min(7_000, int(round(float(item.primary_used_percent) * 70))))
        else:
            detail += priority_scale_offset(priority_offset_from_reset_at(item.primary_reset_at or item.current_reset_at), 3_500)
        if item.individual_used_percent is not None:
            detail += max(0, min(9_000, int(round(float(item.individual_used_percent) * 90))))
        else:
            detail += priority_scale_offset(priority_offset_from_reset_at(item.individual_reset_at or item.current_reset_at), 4_500)
        detail += priority_scale_offset(priority_offset_from_reset_at(item.primary_reset_at or item.current_reset_at), 2_500)
        detail = min(detail_budget, detail)
    else:
        detail = priority_scale_offset(priority_offset_from_reset_at(item.current_reset_at), detail_budget)
    return max(0, min(PRIORITY_DETAIL_MAX_OFFSET, class_offset + detail - int(item.priority_bias or 0)))


def detailed_priority_for_group(group: str, reset_at: Optional[int], bias: int = 0) -> int:
    base = priority_for_group(group)
    if group not in DAY_BUCKETS or reset_at is None:
        return base
    offset = priority_offset_from_reset_at(reset_at) - int(bias or 0)
    offset = max(0, min(PRIORITY_DETAIL_MAX_OFFSET, offset))
    return base - offset


def reset_day_bucket(reset_at: Optional[int], now_dt: Optional[datetime] = None) -> Optional[str]:
    if reset_at is None:
        return None
    if now_dt is None:
        now_dt = datetime.now(SHANGHAI_TZ)
    target_date = datetime.fromtimestamp(int(reset_at), SHANGHAI_TZ).date()
    day_diff = (target_date - now_dt.date()).days
    bucket_index = max(0, min(len(DAY_BUCKETS) - 1, day_diff))
    return DAY_BUCKETS[bucket_index]


def format_reset_day(reset_at: Optional[int]) -> Optional[str]:
    if reset_at is None:
        return None
    return datetime.fromtimestamp(int(reset_at), SHANGHAI_TZ).strftime("%Y-%m-%d")


def collect_priority_group_counts(records: List[CredentialPlan]) -> Dict[str, int]:
    counts = empty_priority_group_counts()
    for item in records:
        injected_bucket = injected_bucket_from_priority(item.priority_group or "", item.desired_priority)
        if injected_bucket:
            counts["reset_at_missing_injected"] += 1
        group = injected_bucket or item.priority_group or ""
        if group in counts:
            counts[group] += 1
    return counts


def format_priority_group_counts(counts: dict) -> str:
    parts = [f"{bucket.upper()}={int(counts.get(bucket) or 0)}" for bucket in DAY_BUCKETS]
    parts.append(f"待发现={int(counts.get('reset_at_missing') or 0)}")
    parts.append(f"发现入轮询={int(counts.get('reset_at_missing_injected') or 0)}")
    parts.append(f"额度耗尽={int(counts.get('quota_exhausted') or 0)}")
    parts.append(f"401={int(counts.get('invalid_401') or 0)}")
    return " ".join(parts)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class CPAManagerClient:
    def __init__(self, base_url: str, username: str, password: str, totp_secret: str):
        self.base_url = base_url.rstrip("/")
        self.username = username
        self.password = password
        self.totp_secret = totp_secret
        self.cookie_jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookie_jar))

    def login(self) -> None:
        otp = generate_totp(self.totp_secret)
        payload = json.dumps(
            {"username": self.username, "password": self.password, "otp_code": otp}
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/auth/login",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with self.opener.open(req, timeout=20) as resp:
            if resp.status != 200:
                raise SyncError(f"cpamanager 登录失败: HTTP {resp.status}")

    def state(self) -> dict:
        with self.opener.open(f"{self.base_url}/api/state", timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return data.get("state") or data

    def run_action(
        self,
        action: str,
        panel_id: str = "",
        config: Optional[dict] = None,
        selected_rows: Optional[List[str]] = None,
        timeout: int = 7200,
    ) -> dict:
        payload = {"action": action}
        if config is not None:
            payload["config"] = config
        if panel_id:
            payload["active_panel_id"] = panel_id
        if selected_rows is not None:
            payload["selected_rows"] = list(selected_rows)
        req = urllib.request.Request(
            f"{self.base_url}/api/run",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with self.opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if data.get("ok") is not True:
            raise SyncError(f"cpamanager action failed: action={action} response={data}")
        return data


class PanelManagementClient:
    def __init__(self, panel_id: str, panel_name: str, base_url: str, token: str):
        self.panel_id = panel_id
        self.panel_name = panel_name
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
            }
        )

    def list_auth_files(self) -> List[dict]:
        resp = self.session.get(f"{self.base_url}/v0/management/auth-files", timeout=30)
        resp.raise_for_status()
        return (resp.json().get("files") or [])

    def download_auth_file(self, name: str) -> str:
        resp = self.session.get(
            f"{self.base_url}/v0/management/auth-files/download",
            params={"name": name},
            timeout=30,
        )
        resp.raise_for_status()
        return resp.text

    def upload_auth_file(self, name: str, raw_text: str) -> None:
        url = f"{self.base_url}/v0/management/auth-files?name={urllib.parse.quote(name, safe='')}"
        resp = self.session.post(
            url,
            data=raw_text.encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.token}", "Accept": "application/json"},
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("status") != "ok":
            raise SyncError(f"上传凭证失败: panel={self.panel_id} name={name} response={data}")

    def patch_status(self, name: str, disabled: bool) -> None:
        resp = self.session.patch(
            f"{self.base_url}/v0/management/auth-files/status",
            json={"name": name, "disabled": bool(disabled)},
            headers={"Content-Type": "application/json"},
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get("status") != "ok":
            raise SyncError(
                f"修改启用状态失败: panel={self.panel_id} name={name} disabled={disabled} response={data}"
            )


def load_review_401(path: Path) -> Dict[Tuple[str, str], dict]:
    if not path.exists():
        return {}
    payload = load_json(path)
    out = {}
    for item in (payload.get("entries") or []):
        panel_id = str(item.get("panel_id") or "").strip()
        name = str(item.get("name") or "").strip()
        if panel_id and name:
            out[(panel_id, name)] = item
    return out


def load_disabled_reasons(path: Path) -> Dict[Tuple[str, str], dict]:
    if not path.exists():
        return {}
    payload = load_json(path)
    entries = payload.get("entries") or []
    if isinstance(entries, dict):
        entries = list(entries.values())
    out = {}
    for item in entries:
        panel_id = str(item.get("panel_id") or "").strip()
        name = str(item.get("name") or "").strip()
        if panel_id and name:
            out[(panel_id, name)] = item
    return out


def load_reason_maps() -> Tuple[Dict[Tuple[str, str], dict], Dict[Tuple[str, str], dict]]:
    return (
        load_review_401(DATA_DIR / "review_401.json"),
        load_disabled_reasons(DATA_DIR / "disabled_reasons.json"),
    )


def review_401_blocks_priority(entry: Optional[dict], now_ts: Optional[int] = None) -> bool:
    """Return True while a 401 review entry must stay at priority=0."""
    if not entry:
        return False
    status = str(entry.get("last_recovery_status") or "").strip().lower()
    if status == REVIEW_401_STABLE_STATUS:
        return False
    if status == REVIEW_401_OBSERVE_STATUS:
        try:
            observe_until = int(entry.get("observe_until") or 0)
        except Exception:
            observe_until = 0
        try:
            success_count = int(entry.get("observed_success_count") or 0)
        except Exception:
            success_count = 0
        now = int(now_ts or time.time())
        if observe_until > 0 and now >= observe_until and success_count >= REVIEW_401_OBSERVE_SUCCESS_REQUIRED:
            return False
    return True


def classify_row(row: dict, review_401: Dict[Tuple[str, str], dict], disabled_reasons: Dict[Tuple[str, str], dict]) -> Tuple[str, Optional[int], str]:
    panel_id = str(row.get("panel_id") or "").strip()
    name = str(row.get("name") or "").strip()
    key = (panel_id, name)
    reason = ""
    review_entry = review_401.get(key)
    disabled_entry = disabled_reasons.get(key)
    status_key = str(row.get("status_key") or "").strip()

    if review_401_blocks_priority(review_entry) or str(row.get("invalid_401_kind") or "").strip() or status_key == "invalid_401":
        label = str((review_entry or {}).get("reason_label") or row.get("invalid_401_label") or "401").strip()
        return "invalid_401", None, label

    quota_tracked = (
        status_key == "invalid_quota"
        or bool(row.get("quota_exhausted_tracked"))
        or str(row.get("priority_group") or "").strip() == "quota_exhausted"
        or (disabled_entry and str(disabled_entry.get("reason_kind") or "").strip() == "quota_exhausted")
    )
    if quota_tracked:
        reset_at = None
        if disabled_entry:
            reset_at = optional_int(disabled_entry.get("reset_at"))
        if reset_at is None:
            reset_at = optional_int(row.get("db_reset_at"))
        if reset_at is None:
            reset_at = parse_reset_at_from_text(row.get("usage") or "")
        reason = str(
            (disabled_entry or {}).get("reason_detail")
            or (disabled_entry or {}).get("reason_label")
            or row.get("error")
            or row.get("usage")
            or "额度耗尽"
        ).strip()
        return "quota_exhausted", reset_at, reason

    reset_at = parse_reset_at_from_text(row.get("usage") or "")
    if reset_at is not None:
        return "healthy_known_reset", reset_at, str(row.get("usage") or "").strip()
    return "reset_at_missing", None, str(row.get("status") or "").strip()


def classify_rows(rows: List[dict], review_401: Dict[Tuple[str, str], dict], disabled_reasons: Dict[Tuple[str, str], dict]) -> List[dict]:
    out = []
    for row in rows:
        classification, reset_at, reason = classify_row(row, review_401, disabled_reasons)
        out.append(
            {
                "panel_id": str(row.get("panel_id") or "").strip(),
                "panel_name": str(row.get("panel_name") or "").strip(),
                "name": str(row.get("name") or "").strip(),
                "row_key": str(row.get("row_key") or "").strip(),
                "status_key": str(row.get("status_key") or "").strip(),
                "disabled": bool(row.get("disabled")),
                "classification": classification,
                "reset_at": reset_at,
                "reason": reason,
            }
        )
    return out


def assign_priorities(records: List[CredentialPlan], priority_reset_window_minutes: int = DEFAULT_PRIORITY_RESET_WINDOW_MINUTES) -> None:
    now_dt = datetime.now(SHANGHAI_TZ)
    priority_reset_window_minutes = normalize_priority_reset_window_minutes(priority_reset_window_minutes)
    for item in records:
        tier = credential_membership_tier(item.name, item.account, item.reason)
        if tier == "team":
            team_resets = [ts for ts in (item.primary_reset_at, item.individual_reset_at, item.current_reset_at) if ts is not None]
            if team_resets:
                item.current_reset_at = min(team_resets)
        if item.classification == "healthy_known_reset":
            item.priority_group = reset_day_bucket(item.current_reset_at, now_dt) or "reset_at_missing"
        elif item.classification == "reset_at_missing":
            item.priority_group = "reset_at_missing"
        elif item.classification == "quota_exhausted":
            item.priority_group = "quota_exhausted"
        else:
            item.priority_group = "invalid_401"
        if item.priority_group in DAY_BUCKETS:
            # 同一天内按粗时间窗口分 priority：窗口内同优先级，窗口间仍有先后。
            # 这样 03:30 和 03:31 这类相近 reset 会一起轮询，但 00:xx / 12:xx / 23:xx 仍可区分。
            offset = priority_windowed_offset_from_reset_at(item.current_reset_at, priority_reset_window_minutes)
            offset = max(0, min(PRIORITY_DETAIL_MAX_OFFSET, offset - int(item.priority_bias or 0)))
            item.desired_priority = priority_for_group(item.priority_group) - offset
        else:
            item.desired_priority = detailed_priority_for_group(
                item.priority_group,
                item.current_reset_at,
                bias=item.priority_bias,
            )


def build_plan(config: dict, cpamanager_base: str, enable_non401: bool) -> Tuple[List[CredentialPlan], dict]:
    manager = CPAManagerClient(
        cpamanager_base,
        str(config.get("web_login_username") or "").strip(),
        str(config.get("web_login_password") or "").strip(),
        str(config.get("web_totp_secret") or "").strip(),
    )
    manager.login()
    state = manager.state()
    rows = state.get("rows") or []
    review_401 = load_review_401(DATA_DIR / "review_401.json")
    disabled_reasons = load_disabled_reasons(DATA_DIR / "disabled_reasons.json")

    root_priority_biases = normalize_priority_biases(config.get("priority_biases"))
    root_priority_reset_window_minutes = normalize_priority_reset_window_minutes(
        config.get("priority_reset_window_minutes")
    )
    root_adaptive_rotation = normalize_priority_adaptive_rotation_config(config)
    root_discovery_injection = normalize_priority_discovery_injection_config(config)
    root_discovery_cooldown = normalize_priority_discovery_cooldown_config(config)
    panel_defs = {}
    for panel in (config.get("panels") or []):
        panel_id = str(panel.get("id") or "").strip()
        if panel_id:
            panel_priority_biases = dict(root_priority_biases)
            panel_priority_biases.update(normalize_priority_biases(panel.get("priority_biases")))
            panel_adaptive_rotation = dict(root_adaptive_rotation)
            for raw_key, short_key in (
                ("priority_adaptive_rotation_enabled", "enabled"),
                ("priority_rotation_bucket_min_size", "min_size"),
                ("priority_rotation_bucket_max_size", "max_size"),
                ("priority_rotation_target_buckets", "target_buckets"),
            ):
                if raw_key in panel:
                    panel_adaptive_rotation[short_key] = panel.get(raw_key)
            panel_adaptive_rotation = normalize_priority_adaptive_rotation_config(panel_adaptive_rotation)
            panel_discovery_injection = dict(root_discovery_injection)
            for raw_key, short_key in (
                ("priority_discovery_injection_enabled", "enabled"),
                ("priority_discovery_injection_ratio_percent", "ratio_percent"),
                ("priority_discovery_injection_min_per_bucket", "min_per_bucket"),
                ("priority_discovery_injection_max_per_bucket", "max_per_bucket"),
                ("priority_discovery_injection_slots_per_bucket", "slots_per_bucket"),
                ("priority_discovery_injection_rotation_days", "rotation_days"),
            ):
                if raw_key in panel:
                    panel_discovery_injection[short_key] = panel.get(raw_key)
            panel_discovery_injection = normalize_priority_discovery_injection_config(panel_discovery_injection)
            panel_discovery_cooldown = dict(root_discovery_cooldown)
            for raw_key, short_key in (
                ("priority_discovery_cooldown_enabled", "enabled"),
                ("priority_discovery_cooldown_after_hours", "after_hours"),
                ("priority_discovery_cooldown_max_days", "max_days"),
            ):
                if raw_key in panel:
                    panel_discovery_cooldown[short_key] = panel.get(raw_key)
            panel_discovery_cooldown = normalize_priority_discovery_cooldown_config(panel_discovery_cooldown)
            panel_defs[panel_id] = {
                "name": str(panel.get("name") or panel_id).strip(),
                "base_url": str(panel.get("base_url") or "").strip(),
                "token": str(panel.get("token") or panel.get("cpa_password") or "").strip(),
                "priority_biases": panel_priority_biases,
                "priority_reset_window_minutes": normalize_priority_reset_window_minutes(
                    panel.get("priority_reset_window_minutes"),
                    default=root_priority_reset_window_minutes,
                ),
                "priority_adaptive_rotation": panel_adaptive_rotation,
                "priority_discovery_injection": panel_discovery_injection,
                "priority_discovery_cooldown": panel_discovery_cooldown,
            }

    panel_clients = {
        panel_id: PanelManagementClient(panel_id, info["name"], info["base_url"], info["token"])
        for panel_id, info in panel_defs.items()
    }

    remote_auths = {}
    for panel_id, client in panel_clients.items():
        for auth in client.list_auth_files():
            name = str(auth.get("name") or "").strip()
            if not name:
                continue
            remote_auths[(panel_id, name)] = auth

    local_state_maps: Dict[str, Dict[str, dict]] = {}
    try:
        local_db = CredentialDB(credential_db_path(CONFIG_PATH))
        try:
            for panel_id in panel_defs:
                local_state_maps[panel_id] = local_db.state_map(panel_id)
        finally:
            local_db.close()
    except Exception:
        local_state_maps = {}

    plans_by_panel: Dict[str, List[CredentialPlan]] = defaultdict(list)
    for row in rows:
        panel_id = str(row.get("panel_id") or "").strip()
        name = str(row.get("name") or "").strip()
        if panel_id not in panel_defs or not name:
            continue
        remote = remote_auths.get((panel_id, name))
        if remote is None:
            continue
        local_row = (local_state_maps.get(panel_id) or {}).get(name) or {}
        classification, reset_at, reason = classify_row(row, review_401, disabled_reasons)
        previous_discovery_bucket = injected_bucket_from_priority(
            str(local_row.get("priority_group") or ""),
            optional_int(local_row.get("priority_desired")),
        )
        current_disabled = bool(remote.get("disabled"))
        # 401 凭证不再由管理器停用：保持启用但沉到最低 priority，
        # 让 CPA 自身持续接管 refresh/access-token 恢复。
        desired_disabled = False if classification == "invalid_401" else current_disabled
        if classification == "reset_at_missing":
            desired_disabled = current_disabled
        elif classification != "invalid_401" and not enable_non401:
            desired_disabled = current_disabled
        raw_priority = None
        # Current priority is read lazily later; leave placeholder for now.
        priority_bias = resolve_priority_bias(
            panel_defs[panel_id].get("priority_biases") or {},
            name,
            str(row.get("account") or "").strip(),
        )
        plans_by_panel[panel_id].append(
            CredentialPlan(
                panel_id=panel_id,
                panel_name=panel_defs[panel_id]["name"],
                base_url=panel_defs[panel_id]["base_url"],
                token=panel_defs[panel_id]["token"],
                name=name,
                account=str(row.get("account") or "").strip(),
                classification=classification,
                current_disabled=current_disabled,
                desired_disabled=desired_disabled,
                current_priority=raw_priority,
                desired_priority=0,
                current_reset_at=reset_at,
                primary_reset_at=optional_int(row.get("primary_reset_at")),
                individual_reset_at=optional_int(row.get("individual_reset_at")),
                primary_used_percent=optional_float(row.get("primary_used_percent")),
                individual_used_percent=optional_float(row.get("individual_used_percent")),
                reason=reason,
                priority_group="",
                row_key=str(row.get("row_key") or "").strip(),
                priority_bias=priority_bias,
                first_seen_at=int_config(local_row.get("first_seen_at"), 0, 0, 10 ** 10),
                last_seen_at=int_config(local_row.get("last_seen_at"), 0, 0, 10 ** 10),
                updated_at=int_config(local_row.get("updated_at") or local_row.get("last_state_sync_at"), 0, 0, 10 ** 10),
                last_priority_applied_at=int_config(local_row.get("last_priority_applied_at"), 0, 0, 10 ** 10),
                discovery_injected_at=(
                    int_config(local_row.get("discovery_injected_at"), 0, 0, 10 ** 10)
                    if previous_discovery_bucket
                    else 0
                ),
                discovery_cooldown_days=(
                    int_config(local_row.get("discovery_cooldown_days"), 0, 0, 365)
                    if previous_discovery_bucket
                    else 0
                ),
                previous_discovery_bucket=previous_discovery_bucket,
            )
        )

    final_plans: List[CredentialPlan] = []
    summary = {}
    for panel_id, records in plans_by_panel.items():
        assign_priorities(
            records,
            priority_reset_window_minutes=panel_defs[panel_id].get("priority_reset_window_minutes") or root_priority_reset_window_minutes,
        )
        rotation_config = panel_defs[panel_id].get("priority_adaptive_rotation") or root_adaptive_rotation
        cooldown_config = panel_defs[panel_id].get("priority_discovery_cooldown") or root_discovery_cooldown
        rotation_runtime_config = dict(rotation_config)
        rotation_runtime_config.update(
            {
                "priority_discovery_cooldown_enabled": cooldown_config.get("enabled"),
                "priority_discovery_cooldown_after_hours": cooldown_config.get("after_hours"),
                "priority_discovery_cooldown_max_days": cooldown_config.get("max_days"),
            }
        )
        rotation_summary = apply_priority_adaptive_rotation(records, rotation_runtime_config)
        if bool((rotation_summary or {}).get("enabled")):
            by_bucket = {bucket: 0 for bucket in DAY_BUCKETS}
            for item in records:
                if bool(item.discovery_injected) and item.discovery_bucket in by_bucket:
                    by_bucket[item.discovery_bucket] += 1
            discovery_summary = {
                "enabled": True,
                "injected": sum(by_bucket.values()),
                "by_bucket": by_bucket,
            }
        else:
            discovery_runtime_config = dict(panel_defs[panel_id].get("priority_discovery_injection") or root_discovery_injection)
            discovery_runtime_config.update(
                {
                    "priority_discovery_cooldown_enabled": cooldown_config.get("enabled"),
                    "priority_discovery_cooldown_after_hours": cooldown_config.get("after_hours"),
                    "priority_discovery_cooldown_max_days": cooldown_config.get("max_days"),
                }
            )
            discovery_summary = apply_priority_discovery_injection(
                records,
                discovery_runtime_config,
            )
        group_counts = collect_priority_group_counts(records)
        summary[panel_id] = {
            "panel_name": panel_defs[panel_id]["name"],
            "total": len(records),
            "healthy_known_reset": sum(1 for item in records if item.classification == "healthy_known_reset"),
            "reset_at_missing": sum(1 for item in records if item.classification == "reset_at_missing"),
            "quota_exhausted": sum(1 for item in records if item.classification == "quota_exhausted"),
            "invalid_401": sum(1 for item in records if item.classification == "invalid_401"),
            "rotation_bucket_size": int((rotation_summary or {}).get("bucket_size") or 0),
            "rotation_bucket_count": int((rotation_summary or {}).get("bucket_count") or 0),
            "discovery_injected": int(discovery_summary.get("injected") or 0),
            "discovery_cooldown": sum(1 for item in records if item.discovery_injected and item.discovery_cooldown_days > 0),
            "discovery_injected_by_bucket": discovery_summary.get("by_bucket") or {},
            "priority_groups": group_counts,
        }
        final_plans.extend(records)

    return final_plans, summary


def group_plans(plans: List[CredentialPlan]) -> Dict[str, List[CredentialPlan]]:
    grouped: Dict[str, List[CredentialPlan]] = defaultdict(list)
    for item in plans:
        grouped[item.panel_id].append(item)
    return grouped


def priority_write_limit_config(config: dict, panel_id: str = "") -> dict:
    root = config or {}
    panel_cfg = {}
    target_panel_id = str(panel_id or "").strip()
    if target_panel_id:
        for panel in root.get("panels") or []:
            if isinstance(panel, dict) and str(panel.get("id") or "").strip() == target_panel_id:
                panel_cfg = panel
                break

    def value(key, default):
        out = panel_cfg.get(key) if isinstance(panel_cfg, dict) else None
        if out in (None, ""):
            out = root.get(key, default)
        return out

    return {
        "enabled": bool_config(value("priority_write_limit_enabled", DEFAULT_PRIORITY_WRITE_LIMIT_ENABLED), DEFAULT_PRIORITY_WRITE_LIMIT_ENABLED),
        "per_window": int_config(value("priority_write_limit_per_day", DEFAULT_PRIORITY_WRITE_LIMIT_PER_DAY), DEFAULT_PRIORITY_WRITE_LIMIT_PER_DAY, 0, 100),
        "window_seconds": int_config(value("priority_write_limit_window_hours", DEFAULT_PRIORITY_WRITE_LIMIT_WINDOW_HOURS), DEFAULT_PRIORITY_WRITE_LIMIT_WINDOW_HOURS, 1, 24 * 30) * 60 * 60,
    }


def priority_write_limit_exempt_item(item) -> bool:
    group = str(getattr(item, "priority_group", "") or "").strip().lower()
    classification = str(getattr(item, "classification", "") or "").strip().lower()
    current = getattr(item, "current_priority", None)
    desired = getattr(item, "desired_priority", None)
    try:
        quota_recovery = current is not None and desired is not None and int(current) <= QUOTA_PRIORITY < int(desired)
    except Exception:
        quota_recovery = False
    return group in {"invalid_401", "quota_exhausted"} or classification in {"invalid_401", "quota_exhausted"} or quota_recovery


def priority_rate_limited_keys(config_path: Path, config: dict, items: List[CredentialPlan]) -> set:
    candidates_by_panel: Dict[str, List[CredentialPlan]] = defaultdict(list)
    for item in items or []:
        if not item.needs_priority_update:
            continue
        if priority_write_limit_exempt_item(item):
            continue
        candidates_by_panel[item.panel_id].append(item)
    if not candidates_by_panel:
        return set()

    db = CredentialDB(credential_db_path(config_path))
    now_ts = int(time.time())
    limited = set()
    try:
        for panel_id, panel_items in candidates_by_panel.items():
            limit_cfg = priority_write_limit_config(config, panel_id)
            per_window = int(limit_cfg.get("per_window") or 0)
            if not bool(limit_cfg.get("enabled")) or per_window <= 0:
                continue
            since_ts = now_ts - int(limit_cfg.get("window_seconds") or (24 * 60 * 60))
            names = [item.name for item in panel_items]
            counts = db.event_counts_since(panel_id, names, "priority_applied", since_ts=since_ts)
            for item in panel_items:
                count = int(counts.get(item.name) or 0)
                if count <= 0 and int_config(getattr(item, "last_priority_applied_at", 0), 0, 0, 10 ** 10) >= since_ts:
                    count = 1
                if count >= per_window:
                    limited.add((item.panel_id, item.name))
    finally:
        db.close()
    return limited


def sync_priority_plan_to_db(config_path: Path, plan: List[CredentialPlan], applied: bool = False) -> None:
    db = CredentialDB(credential_db_path(config_path))
    applied_at = int(time.time()) if applied else None
    try:
        payload = []
        applied_events = []
        for item in plan:
            current_priority = item.current_priority
            priority_applied = bool(getattr(item, "priority_applied_this_run", False))
            if applied and priority_applied:
                current_priority = item.desired_priority
            payload.append(
                {
                    "panel_id": item.panel_id,
                    "panel_name": item.panel_name,
                    "name": item.name,
                    "priority_current": current_priority,
                    "priority_desired": item.desired_priority,
                    "priority_group": item.priority_group,
                    "last_priority_applied_at": applied_at if applied and priority_applied else None,
                    "discovery_injected_at": item.discovery_injected_at if item.discovery_injected else 0,
                    "discovery_cooldown_days": item.discovery_cooldown_days if item.discovery_injected else 0,
                }
            )
            if applied and priority_applied:
                applied_events.append(
                    {
                        "panel_id": item.panel_id,
                        "name": item.name,
                        "event_type": "priority_applied",
                        "event_source": "priority_sync_apply",
                        "payload": {
                            "priority_group": item.priority_group,
                            "priority_desired": item.desired_priority,
                        },
                        "created_at": applied_at,
                    }
                )
        db.update_priority_records(payload, applied_at=applied_at)
        if applied_events:
            db.append_events(applied_events)
    finally:
        db.close()


def rewrite_priority_only(raw_text: str, desired_priority: int) -> str:
    original = json.loads(raw_text)
    before = dict(original)
    original["priority"] = int(desired_priority)
    changed_keys = {key for key in set(before) | set(original) if before.get(key) != original.get(key)}
    if changed_keys - {"priority"}:
        raise SyncError(f"检测到非 priority 字段被修改: {sorted(changed_keys)}")
    return json.dumps(original, ensure_ascii=False, indent=2)


def backup_path_for(stamp: str, panel_id: str, name: str) -> Path:
    safe_name = name.replace("/", "_")
    return BACKUP_ROOT / stamp / panel_id / safe_name


def apply_plan(config: dict, cpamanager_base: str, plan: List[CredentialPlan], only_panel: Optional[str], config_path: Optional[Path] = None) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
    grouped = group_plans(plan)
    limited_keys = priority_rate_limited_keys(Path(config_path or CONFIG_PATH), config, plan)
    manifest = {
        "version": MANIFEST_VERSION,
        "created_at": int(time.time()),
        "cpamanager_base": cpamanager_base,
        "panels": {},
    }

    for panel in (config.get("panels") or []):
        panel_id = str(panel.get("id") or "").strip()
        if not panel_id or (only_panel and panel_id != only_panel):
            continue
        panel_name = str(panel.get("name") or panel_id).strip()
        token = str(panel.get("token") or panel.get("cpa_password") or "").strip()
        base_url = str(panel.get("base_url") or "").strip()
        client = PanelManagementClient(panel_id, panel_name, base_url, token)
        panel_entries = []
        panel_skipped_rate_limited = 0
        for item in grouped.get(panel_id, []):
            if not item.needs_change:
                continue
            priority_limited = (item.panel_id, item.name) in limited_keys and item.needs_priority_update
            if priority_limited and not item.needs_status_update:
                setattr(item, "priority_apply_skipped_rate_limit", True)
                panel_skipped_rate_limited += 1
                continue
            raw_text = client.download_auth_file(item.name)
            backup_path = backup_path_for(stamp, panel_id, item.name)
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            backup_path.write_text(raw_text, encoding="utf-8")
            os.chmod(backup_path, 0o600)
            item.current_priority = parse_priority_from_json(raw_text)
            raw_desired = raw_text
            priority_limited = (item.panel_id, item.name) in limited_keys and item.needs_priority_update
            if item.needs_priority_update and not priority_limited:
                raw_desired = rewrite_priority_only(raw_text, item.desired_priority)
                client.upload_auth_file(item.name, raw_desired)
                verify_text = client.download_auth_file(item.name)
                if sha256_text(verify_text) != sha256_text(raw_desired):
                    raise SyncError(f"priority 写回校验失败: panel={panel_id} name={item.name}")
                setattr(item, "priority_applied_this_run", True)
            elif priority_limited:
                setattr(item, "priority_apply_skipped_rate_limit", True)
                panel_skipped_rate_limited += 1
            if item.needs_status_update:
                client.patch_status(item.name, item.desired_disabled)
            panel_entries.append(
                {
                    "name": item.name,
                    "account": item.account,
                    "classification": item.classification,
                    "priority_group": item.priority_group,
                    "discovery_injected": bool(item.discovery_injected),
                    "discovery_bucket": item.discovery_bucket,
                    "discovery_slot": item.discovery_slot,
                    "discovery_injected_at": item.discovery_injected_at,
                    "discovery_cooldown_days": item.discovery_cooldown_days,
                    "discovery_cooldown_bucket": item.discovery_cooldown_bucket,
                    "reset_at": item.current_reset_at,
                    "priority_bias": item.priority_bias,
                    "reason": item.reason,
                    "backup_file": str(backup_path),
                    "backup_sha256": sha256_text(raw_text),
                    "current_disabled": item.current_disabled,
                    "desired_disabled": item.desired_disabled,
                    "current_priority": item.current_priority,
                    "desired_priority": item.desired_priority,
                    "priority_applied": bool(getattr(item, "priority_applied_this_run", False)),
                    "priority_rate_limited": bool(getattr(item, "priority_apply_skipped_rate_limit", False)),
                }
            )
        manifest["panels"][panel_id] = {
            "panel_name": panel_name,
            "base_url": base_url,
            "skipped_rate_limited": panel_skipped_rate_limited,
            "entries": panel_entries,
        }

    manifest_path = BACKUP_ROOT / stamp / "manifest.json"
    write_json(manifest_path, manifest)
    os.chmod(manifest_path, 0o600)
    return stamp


def restore_backup(config: dict, stamp: str, only_panel: Optional[str]) -> None:
    manifest_path = BACKUP_ROOT / stamp / "manifest.json"
    if not manifest_path.exists():
        raise SyncError(f"备份不存在: {manifest_path}")
    manifest = load_json(manifest_path)

    panel_config = {}
    for panel in (config.get("panels") or []):
        panel_id = str(panel.get("id") or "").strip()
        if panel_id:
            panel_config[panel_id] = panel

    for panel_id, panel_data in (manifest.get("panels") or {}).items():
        if only_panel and panel_id != only_panel:
            continue
        panel = panel_config.get(panel_id)
        if panel is None:
            raise SyncError(f"当前 config.json 缺少面板配置: {panel_id}")
        client = PanelManagementClient(
            panel_id,
            str(panel.get("name") or panel_id).strip(),
            str(panel.get("base_url") or "").strip(),
            str(panel.get("token") or panel.get("cpa_password") or "").strip(),
        )
        for entry in (panel_data.get("entries") or []):
            backup_file = Path(str(entry.get("backup_file") or ""))
            if not backup_file.exists():
                raise SyncError(f"缺少备份文件: {backup_file}")
            raw_text = backup_file.read_text(encoding="utf-8")
            if sha256_text(raw_text) != str(entry.get("backup_sha256") or ""):
                raise SyncError(f"备份校验失败: {backup_file}")
            client.upload_auth_file(str(entry.get("name") or ""), raw_text)
            client.patch_status(str(entry.get("name") or ""), bool(entry.get("current_disabled")))


def print_plan(plan: List[CredentialPlan], summary: dict, only_panel: Optional[str]) -> None:
    filtered_summary = summary
    if only_panel:
        filtered_summary = {only_panel: summary.get(only_panel) or {}}
    print(json.dumps(filtered_summary, ensure_ascii=False, indent=2))
    print("---")
    preview = []
    for item in sorted(
        plan,
        key=lambda x: (
            x.panel_id,
            PRIORITY_GROUP_RANK.get(x.priority_group or "", len(PRIORITY_GROUP_ORDER)),
            x.current_reset_at or 2**31,
            x.name,
        ),
    ):
        preview.append(
            {
                "panel_id": item.panel_id,
                "name": item.name,
                "classification": item.classification,
                "priority_group": item.priority_group,
                "discovery_injected": bool(item.discovery_injected),
                "discovery_bucket": item.discovery_bucket,
                "discovery_slot": item.discovery_slot,
                "discovery_injected_at": item.discovery_injected_at,
                "discovery_cooldown_days": item.discovery_cooldown_days,
                "discovery_cooldown_bucket": item.discovery_cooldown_bucket,
                "current_disabled": item.current_disabled,
                "desired_disabled": item.desired_disabled,
                "current_priority": item.current_priority,
                "desired_priority": item.desired_priority,
                "reset_at": item.current_reset_at,
                "reset_day": format_reset_day(item.current_reset_at),
                "priority_bias": item.priority_bias,
                "reason": item.reason,
            }
        )
    print(json.dumps(preview[:50], ensure_ascii=False, indent=2))
    if len(preview) > 50:
        print(f"... total={len(preview)}")


def write_workflow_report(report: dict) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
    path = REPORT_ROOT / f"{stamp}.json"
    write_json(path, report)
    os.chmod(path, 0o600)
    return path


def try_write_workflow_report(report: dict) -> Optional[Path]:
    try:
        path = write_workflow_report(report)
        report["report_path"] = str(path)
        report.pop("report_write_error", None)
        return path
    except Exception as exc:
        report["report_write_error"] = str(exc)
        print(f"WARN: workflow report write failed: {exc}", file=sys.stderr)
        return None


def send_tg_notification(message: str, notify_script: Path = DEFAULT_NOTIFY_SCRIPT) -> bool:
    if not notify_script.exists():
        print(f"WARN: notify script missing: {notify_script}", file=sys.stderr)
        return False
    try:
        subprocess.run([str(notify_script), message], check=True, timeout=120)
        return True
    except Exception as exc:
        print(f"WARN: TG notify failed: {exc}", file=sys.stderr)
        return False


def summarize_changes(plan: List[CredentialPlan]) -> dict:
    changed = [item for item in plan if item.needs_change]
    group_counts = collect_priority_group_counts(plan)
    return {
        "total": len(plan),
        "changed": len(changed),
        "priority_updates": sum(1 for item in changed if item.needs_priority_update),
        "status_updates": sum(1 for item in changed if item.needs_status_update),
        "healthy_with_reset": sum(1 for item in plan if item.classification == "healthy_known_reset"),
        "reset_at_missing": sum(1 for item in plan if item.classification == "reset_at_missing"),
        "quota_exhausted": sum(1 for item in plan if item.classification == "quota_exhausted"),
        "disabled_401": sum(1 for item in plan if item.classification == "invalid_401"),
        "discovery_injected": sum(1 for item in plan if item.discovery_injected),
        "discovery_cooldown": sum(1 for item in plan if item.discovery_injected and item.discovery_cooldown_days > 0),
        "priority_groups": group_counts,
    }


def format_tg_message(report: dict) -> str:
    workflow = report.get("workflow") or {}
    state = report.get("state") or {}
    summary = report.get("summary") or {}
    change_summary = report.get("changes") or {}
    apply_info = report.get("apply") or {}
    detect_results = report.get("detect") or []
    recovery_results = report.get("recovery") or []
    status = str(report.get("status") or "unknown")
    lines = [
        f"CPA 优先级任务 {status.upper()}",
        f"时间: {datetime.fromtimestamp(int(workflow.get('ran_at') or time.time()), SHANGHAI_TZ).strftime('%Y-%m-%d %H:%M:%S')} Asia/Shanghai",
        f"模式: {workflow.get('command') or 'workflow'}",
        f"面板: {workflow.get('panel') or 'all'}",
        f"服务状态: auto={state.get('auto_status') or '-'} running={state.get('auto_running')}",
        (
            f"总览: total={state.get('total', 0)} active={state.get('active', 0)} "
            f"closed={state.get('closed', 0)} 401={state.get('invalid_401', 0)} quota={state.get('invalid_quota', 0)}"
        ),
    ]
    if detect_results:
        lines.append("检测结果:")
        for item in detect_results:
            lines.append(
                f"- {item.get('panel_name')}: selected={item.get('selected_rows', 0)} checked={item.get('checked', 0)} 401={item.get('invalid_401', 0)} quota={item.get('invalid_quota', 0)}"
            )
    if recovery_results:
        lines.append("到点恢复:")
        for item in recovery_results:
            lines.append(
                f"- {item.get('panel_name')}: due={item.get('selected_rows', 0)} checked={item.get('checked', 0)} recovered={item.get('recoverable', 0)} still_quota={item.get('still_quota', 0)}"
            )
    if summary:
        lines.append("优先级分层:")
        for panel_id, item in summary.items():
            panel_name = item.get("panel_name") or panel_id
            lines.append(f"- {panel_name}: {format_priority_group_counts(item.get('priority_groups') or {})}")
    if change_summary:
        lines.append(
            f"计划变更: changed={change_summary.get('changed', 0)} priority={change_summary.get('priority_updates', 0)} status={change_summary.get('status_updates', 0)}"
        )
        lines.append(f"分桶统计: {format_priority_group_counts(change_summary.get('priority_groups') or {})}")
    if apply_info:
        lines.append(
            f"实际执行: backup={apply_info.get('backup_stamp', '-')} changed={apply_info.get('changed', 0)}"
        )
    if report.get("report_path"):
        lines.append(f"报告: {report['report_path']}")
    if report.get("report_write_error"):
        lines.append(f"报告写入失败: {report['report_write_error']}")
    if report.get("error"):
        lines.append(f"错误: {report['error']}")
    return "\n".join(lines)


def run_detect(
    manager: CPAManagerClient,
    config: dict,
    only_panel: Optional[str],
    timeout: int,
    classified_rows: List[dict],
) -> List[dict]:
    detect_results = []
    panels = config.get("panels") or []
    allowed_by_panel: Dict[str, List[str]] = defaultdict(list)
    for row in classified_rows:
        panel_id = str(row.get("panel_id") or "").strip()
        if not panel_id or (only_panel and panel_id != only_panel):
            continue
        if row.get("classification") == "invalid_401":
            continue
        if row.get("classification") == "quota_exhausted":
            continue
        row_key = str(row.get("row_key") or "").strip()
        if row_key:
            allowed_by_panel[panel_id].append(row_key)
    for panel in panels:
        panel_id = str(panel.get("id") or "").strip()
        if not panel_id or (only_panel and panel_id != only_panel):
            continue
        selected_rows = allowed_by_panel.get(panel_id, [])
        result = manager.run_action(
            "check_all",
            panel_id=panel_id,
            config=config,
            selected_rows=selected_rows,
            timeout=timeout,
        )
        data = result.get("data") or {}
        detect_results.append(
            {
                "panel_id": panel_id,
                "panel_name": str(panel.get("name") or panel_id).strip(),
                "selected_rows": len(selected_rows),
                "checked": int(data.get("checked") or 0),
                "invalid_401": int(data.get("invalid_401") or 0),
                "invalid_quota": int(data.get("invalid_quota") or 0),
            }
        )
    return detect_results


def run_quota_recovery(
    manager: CPAManagerClient,
    config: dict,
    only_panel: Optional[str],
    timeout: int,
    classified_rows: List[dict],
) -> List[dict]:
    recover_results = []
    due_by_panel: Dict[str, int] = defaultdict(int)
    now_ts = int(time.time())
    for row in classified_rows:
        panel_id = str(row.get("panel_id") or "").strip()
        if not panel_id or (only_panel and panel_id != only_panel):
            continue
        if row.get("classification") != "quota_exhausted":
            continue
        reset_at = row.get("reset_at")
        if reset_at is None:
            continue
        try:
            ready = int(reset_at) <= now_ts
        except Exception:
            ready = False
        if not ready:
            continue
        due_by_panel[panel_id] += 1

    for panel in (config.get("panels") or []):
        panel_id = str(panel.get("id") or "").strip()
        if not panel_id or (only_panel and panel_id != only_panel):
            continue
        due_count = int(due_by_panel.get(panel_id) or 0)
        if due_count <= 0:
            continue
        result = manager.run_action(
            "quota_recheck_due",
            panel_id=panel_id,
            config=config,
            timeout=timeout,
        )
        data = result.get("data") or {}
        recover_results.append(
            {
                "panel_id": panel_id,
                "panel_name": str(panel.get("name") or panel_id).strip(),
                "selected_rows": due_count,
                "checked": int(data.get("checked") or 0),
                "enabled": int(data.get("recovered") or 0),
                "recoverable": int(data.get("recovered") or 0),
                "still_quota": int(data.get("still_quota") or 0),
                "priority_updated": int(data.get("priority_updated") or 0),
                "to_standby": int(data.get("to_standby") or 0),
                "error_count": int(data.get("error_count") or len(data.get("errors") or [])),
            }
        )
    return recover_results


def fill_current_priorities(config: dict, plan: List[CredentialPlan], only_panel: Optional[str]) -> None:
    grouped = group_plans(plan)
    for panel in (config.get("panels") or []):
        panel_id = str(panel.get("id") or "").strip()
        if not panel_id or (only_panel and panel_id != only_panel):
            continue
        client = PanelManagementClient(
            panel_id,
            str(panel.get("name") or panel_id).strip(),
            str(panel.get("base_url") or "").strip(),
            str(panel.get("token") or panel.get("cpa_password") or "").strip(),
        )
        for item in grouped.get(panel_id, []):
            try:
                raw_text = client.download_auth_file(item.name)
                item.current_priority = parse_priority_from_json(raw_text)
            except Exception:
                item.current_priority = None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Safe CPA priority synchronizer")
    parser.add_argument("command", choices=["plan", "apply", "restore", "workflow"])
    parser.add_argument("--config", default=str(CONFIG_PATH))
    parser.add_argument("--cpamanager-base", default=DEFAULT_CPAMANAGER_BASE)
    parser.add_argument("--panel", default="")
    parser.add_argument("--stamp", default="")
    parser.add_argument("--enable-non401", action="store_true")
    parser.add_argument("--patrol-timeout-seconds", type=int, default=7200)
    parser.add_argument("--notify", action="store_true")
    parser.add_argument("--yes", action="store_true")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    config = load_json(Path(args.config))
    only_panel = str(args.panel or "").strip() or None

    if args.command == "restore":
        if not args.stamp:
            raise SyncError("restore 需要 --stamp")
        if not args.yes:
            raise SyncError("restore 需要显式传入 --yes")
        restore_backup(config, args.stamp, only_panel)
        print(f"restore completed: stamp={args.stamp}")
        return 0

    if args.command == "workflow":
        manager = CPAManagerClient(
            args.cpamanager_base,
            str(config.get("web_login_username") or "").strip(),
            str(config.get("web_login_password") or "").strip(),
            str(config.get("web_totp_secret") or "").strip(),
        )
        report = {
            "workflow": {
                "ran_at": int(time.time()),
                "cpamanager_base": args.cpamanager_base,
                "panel": only_panel or "",
                "enable_non401": bool(args.enable_non401),
                "apply_enabled": bool(args.yes),
                "command": "workflow",
            }
        }
        try:
            manager.login()
            review_401, disabled_reasons = load_reason_maps()
            pre_state = manager.state()
            pre_rows = pre_state.get("rows") or []
            classified_before = classify_rows(pre_rows, review_401, disabled_reasons)
            recovery_results = run_quota_recovery(
                manager,
                config,
                only_panel,
                max(60, int(args.patrol_timeout_seconds)),
                classified_before,
            )
            review_401, disabled_reasons = load_reason_maps()
            mid_state = manager.state()
            mid_rows = mid_state.get("rows") or []
            classified_after_recovery = classify_rows(mid_rows, review_401, disabled_reasons)
            detect_results = run_detect(
                manager,
                config,
                only_panel,
                max(60, int(args.patrol_timeout_seconds)),
                classified_after_recovery,
            )
            current_state = manager.state()
            state_summary = current_state.get("summary") or {}
            auto = current_state.get("auto") or {}
            plan, summary = build_plan(config, args.cpamanager_base, enable_non401=bool(args.enable_non401))
            fill_current_priorities(config, plan, only_panel)
            filtered_plan = [item for item in plan if not only_panel or item.panel_id == only_panel]
            sync_priority_plan_to_db(Path(args.config), filtered_plan, applied=False)
            change_summary = summarize_changes(filtered_plan)
            report.update(
                {
                    "status": "success",
                    "recovery": recovery_results,
                    "detect": detect_results,
                    "summary": summary if not only_panel else {only_panel: summary.get(only_panel) or {}},
                    "changes": change_summary,
                    "state": {
                        "auto_running": bool(auto.get("running")),
                        "auto_status": str(auto.get("status") or ""),
                        "total": int(state_summary.get("total") or 0),
                        "active": int(state_summary.get("active") or 0),
                        "closed": int(state_summary.get("closed") or 0),
                        "invalid_401": int(state_summary.get("invalid_401") or 0),
                        "invalid_quota": int(state_summary.get("invalid_quota") or 0),
                    },
                }
            )
            if args.yes:
                stamp = apply_plan(config, args.cpamanager_base, filtered_plan, only_panel, Path(args.config))
                sync_priority_plan_to_db(Path(args.config), filtered_plan, applied=True)
                report["apply"] = {"backup_stamp": stamp, "changed": change_summary.get("changed", 0)}
            report_path = try_write_workflow_report(report)
            if args.notify:
                send_tg_notification(format_tg_message(report))
            if report_path is not None:
                print(f"workflow_report={report_path}")
            if args.yes and report.get("apply"):
                print(f"backup_stamp={report['apply']['backup_stamp']}")
            print_plan(filtered_plan, summary, only_panel)
            return 0
        except Exception as exc:
            report["status"] = "failed"
            report["error"] = str(exc)
            try_write_workflow_report(report)
            if args.notify:
                send_tg_notification(format_tg_message(report))
            raise

    plan, summary = build_plan(config, args.cpamanager_base, enable_non401=bool(args.enable_non401))
    fill_current_priorities(config, plan, only_panel)
    filtered_plan = [item for item in plan if not only_panel or item.panel_id == only_panel]
    sync_priority_plan_to_db(Path(args.config), filtered_plan, applied=False)

    if args.command == "plan":
        print_plan(filtered_plan, summary, only_panel)
        return 0

    if not args.yes:
        raise SyncError("apply 需要显式传入 --yes")
    stamp = apply_plan(config, args.cpamanager_base, filtered_plan, only_panel, Path(args.config))
    sync_priority_plan_to_db(Path(args.config), filtered_plan, applied=True)
    print(f"apply completed: backup_stamp={stamp}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SyncError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
