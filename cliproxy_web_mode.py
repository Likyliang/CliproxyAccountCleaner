#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import asyncio
import base64
import binascii
import concurrent.futures
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import threading
import time
import webbrowser
from datetime import datetime, timedelta
from urllib.parse import parse_qs, quote, urlsplit
from zoneinfo import ZoneInfo

from credential_db import CredentialDB, credential_db_path


class OperationBusyError(RuntimeError):
    pass


def _b(v):
    return v if isinstance(v, bool) else str(v or "").strip().lower() in ("1", "true", "yes", "on")


def _i(v, d, lo=None, hi=None):
    try:
        o = int(v)
    except Exception:
        o = int(d)
    if lo is not None:
        o = max(lo, o)
    if hi is not None:
        o = min(hi, o)
    return o


def _names(v):
    if v is None:
        return []
    if isinstance(v, list):
        src = [str(x or "").strip() for x in v]
    else:
        src = [x.strip() for x in str(v or "").replace(",", "\n").splitlines()]
    out, seen = [], set()
    for n in src:
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _rst(ts):
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M") if ts else ""
    except Exception:
        return ""


def _coerce_unix_timestamp(value):
    """Best-effort conversion of API timestamp values to unix seconds."""
    if value in (None, ""):
        return 0
    try:
        if isinstance(value, (int, float)):
            ts = float(value)
            if ts > 10_000_000_000:
                ts = ts / 1000.0
            return int(ts) if ts > 0 else 0
    except Exception:
        return 0
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        if text.replace(".", "", 1).isdigit():
            ts = float(text)
            if ts > 10_000_000_000:
                ts = ts / 1000.0
            return int(ts) if ts > 0 else 0
    except Exception:
        pass
    try:
        normalized = text.replace("Z", "+00:00")
        return int(datetime.fromisoformat(normalized).timestamp())
    except Exception:
        return 0



def _panel_slug(value):
    text = str(value or "").strip().lower()
    if not text:
        return ""
    out = []
    last_dash = False
    for ch in text:
        if ch.isalnum():
            out.append(ch)
            last_dash = False
        elif out and not last_dash:
            out.append("-")
            last_dash = True
    return "".join(out).strip("-")


def _safe_archive_filename(value):
    name = str(value or "").strip().replace("\\", "_").replace("/", "_")
    return name or "unnamed.json"


def _normalize_totp_secret(raw):
    text = str(raw or "").strip().upper()
    if not text:
        return "", True
    out = []
    for ch in text:
        if ch in " \t\r\n-":
            continue
        if ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567":
            return "", False
        out.append(ch)
    return "".join(out), True


def _decode_totp_secret(secret):
    value = str(secret or "").strip().upper()
    if not value:
        return b""
    padded = value + ("=" * ((8 - (len(value) % 8)) % 8))
    try:
        return base64.b32decode(padded, casefold=True)
    except (binascii.Error, ValueError):
        return b""


def _normalize_totp_code(raw):
    return "".join(ch for ch in str(raw or "") if ch.isdigit())


def _totp_code(secret_bytes, now_ts=None, step=30, digits=6):
    now = int(time.time() if now_ts is None else now_ts)
    counter = max(0, now // int(step))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret_bytes, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    truncated = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(truncated % (10 ** int(digits))).zfill(int(digits))


def _verify_totp(secret, code, now_ts=None, step=30, digits=6, window=1):
    normalized_code = _normalize_totp_code(code)
    if len(normalized_code) != int(digits):
        return False
    secret_bytes = _decode_totp_secret(secret)
    if not secret_bytes:
        return False
    now = int(time.time() if now_ts is None else now_ts)
    for offset in range(-int(window), int(window) + 1):
        if hmac.compare_digest(normalized_code, _totp_code(secret_bytes, now + (offset * int(step)), step=step, digits=digits)):
            return True
    return False


DELETE_HISTORY_FILENAME = "delete_history.json"
REVIEW_401_FILENAME = "review_401.json"
DISABLED_REASON_FILENAME = "disabled_reasons.json"
QUOTA_CHECK_RUNTIME_FILENAME = "quota_check_runtime.json"
EMAIL_STATS_FILENAME = "email_domain_stats.json"
DELETE_HISTORY_SCHEMA_VERSION = 1
DELETE_HISTORY_MAX_EVENTS = 2000
DISABLED_REASON_SCHEMA_VERSION = 1
QUOTA_CHECK_RUNTIME_SCHEMA_VERSION = 1
DELETE_HISTORY_LOCK = threading.RLock()
REVIEW_401_LOCK = threading.RLock()
DISABLED_REASON_LOCK = threading.RLock()
QUOTA_CHECK_RUNTIME_LOCK = threading.RLock()
EMAIL_STATS_LOCK = threading.RLock()
EMAIL_STATS_SCHEMA_VERSION = 2
EMAIL_STATS_REFRESH_INTERVAL_SECONDS = 12 * 60 * 60
EMAIL_STATS_MAX_INVALID_ITEMS = 500
REVIEW_401_RESCUE_INTERVAL_SECONDS = 24 * 60 * 60
REVIEW_401_RESCUE_MAX_AGE_SECONDS = 7 * 24 * 60 * 60
# 401 恢复保护：探测/救援看到 200 后，先进入观察期，继续保持最低 priority。
# 只有观察期结束且至少连续成功若干次，才允许从 review_401 中移出并回到正常优先级同步。
REVIEW_401_OBSERVE_SECONDS = 24 * 60 * 60
REVIEW_401_OBSERVE_SUCCESS_REQUIRED = 2
REVIEW_401_OBSERVE_STATUS = "observing"
REVIEW_401_STABLE_STATUS = "stable"
# 新策略：401 凭证保留在 CPA 内，由 CPA 持续接管 refresh/access-token 恢复；
# 救援队列只复查/恢复/重试，不再满 7 天后归档移出。
REVIEW_401_RESCUE_ARCHIVE_ENABLED = False
DELETE_SOURCE_LABELS = {
    "manual_delete": "手动删除",
    "auto_401_delete": "自动401删除",
    "auto_401_close": "自动401停用",
    "auto_401_mark": "自动401标记",
    "auto_401_rescue_archive": "401救援归档",
    "auto_quota_delete": "自动额度删除",
}
REVIEW_401_REASON_LABELS = {
    "token_expired": "凭证过期",
    "invalid_session": "会话失效",
    "credential_issue": "凭证失效",
    "deactivated": "账号停用",
    "other_401": "其他401",
    "unknown": "未分类",
}
DISABLED_REASON_LABELS = {
    **REVIEW_401_REASON_LABELS,
    "quota_exhausted": "额度耗尽",
    "manual_close": "手动关闭",
    "target_overflow": "活跃目标平衡",
}
DISABLED_REASON_SOURCE_LABELS = {
    "manual_close": "手动关闭",
    "auto_401_close": "自动401停用",
    "auto_quota_close": "自动额度停用",
    "target_overflow_close": "活跃目标平衡停用",
}
AUTO_QUOTA_RESET_GRACE_SECONDS = 60
AUTO_QUOTA_RESET_RETRY_SECONDS = 600
AUTO_WAIT_STEP_SECONDS = 10
QUOTA_CHECKS_ENABLED = True
QUOTA_CHECKS_DISABLED_MESSAGE = "额度查询已临时下线，避免继续触发封禁。"
QUOTA_CHECKS_DISABLED_SHORT = "额度检查已暂停"
DEFAULT_AUTO_QUOTA_CHECK_INTERVAL_MINUTES = 1440
AUTO_BIG_PATROL_HOUR = 3
AUTO_BIG_PATROL_MINUTE = 30
DEFAULT_PROBLEM_CREDENTIAL_INTERVAL_MINUTES = 5
AUTO_PROBLEM_CREDENTIAL_INTERVAL_SECONDS = DEFAULT_PROBLEM_CREDENTIAL_INTERVAL_MINUTES * 60
# 兼容旧变量名：原“前沿额度清扫”已改为 CPA 有问题凭证处理。
AUTO_FRONTIER_QUOTA_INTERVAL_SECONDS = AUTO_PROBLEM_CREDENTIAL_INTERVAL_SECONDS
AUTO_FRONTIER_QUOTA_LIMIT = 10
AUTO_FRONTIER_QUOTA_LIMIT_TEAM = 3
DEFAULT_AUTO_BIG_PATROL_ENABLED = False
DEFAULT_AUTO_401_PATROL_ENABLED = False
DEFAULT_AUTO_PRIORITY_SYNC_ENABLED = True
AUTO_PRIORITY_SYNC_HOUR = 4
AUTO_PRIORITY_SYNC_MINUTE = 10
PRIORITY_DATE_FMT = "%Y-%m-%d %H:%M"
PRIORITY_DAY_BUCKETS = tuple(f"d{i}" for i in range(7))
PRIORITY_DAY_BASE = 10_000_000
PRIORITY_DAY_STEP = 100_000
PRIORITY_RESET_MISSING = PRIORITY_DAY_BASE - (len(PRIORITY_DAY_BUCKETS) * PRIORITY_DAY_STEP)
# 额度耗尽账号必须沉到底部；不要和正常 D 桶只差一档，否则在高并发/高冷却场景下仍会频繁被选中。
PRIORITY_QUOTA = 1_000
PRIORITY_SHANGHAI_TZ = ZoneInfo("Asia/Shanghai")
DEFAULT_AUTO_401_ACTIONABLE_REASON_KINDS = ("token_expired", "invalid_session", "deactivated")
DEFAULT_AUTO_401_UNKNOWN_THRESHOLD = 2
DEFAULT_AUTO_401_UNKNOWN_MIN_AGE_SECONDS = 6 * 60 * 60
DEFAULT_AUTO_401_SAFETY_MIN_CHECKED = 20
DEFAULT_AUTO_401_SAFETY_BAD_RATIO_PERCENT = 80
DEFAULT_AUTO_401_SAFETY_UNKNOWN_RATIO_PERCENT = 80
PRIORITY_DETAIL_MAX_OFFSET = PRIORITY_DAY_STEP - 1
SECONDS_PER_DAY = 24 * 60 * 60
# 健康账号按 reset/更新时间排序后，再按数量分轮询桶。
# 目标是每个精确 priority 至少有一批账号一起分担火力，避免 CPA 因同优先级太少而反复打同一凭证。
DEFAULT_PRIORITY_RESET_WINDOW_MINUTES = 240
# 数量桶默认 50~100 个账号一档；总量小时自动收缩，总量大时最多按 100 个一档继续向后分桶。
DEFAULT_PRIORITY_ADAPTIVE_ROTATION_ENABLED = True
DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE = 50
DEFAULT_PRIORITY_ROTATION_BUCKET_MAX_SIZE = 100
DEFAULT_PRIORITY_ROTATION_TARGET_BUCKETS = len(PRIORITY_DAY_BUCKETS)
# 发现层可直接参与数量分桶；仅在关闭 adaptive rotation 时才走旧的 D 桶尾部注入逻辑。
# 仍保留 priority_group=reset_at_missing；401/额度耗尽/备用/停用账号不注入。
DEFAULT_PRIORITY_DISCOVERY_INJECTION_ENABLED = True
DEFAULT_PRIORITY_DISCOVERY_INJECTION_RATIO_PERCENT = 10
DEFAULT_PRIORITY_DISCOVERY_INJECTION_MIN_PER_BUCKET = 50
DEFAULT_PRIORITY_DISCOVERY_INJECTION_MAX_PER_BUCKET = 100
DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET = 1
DEFAULT_PRIORITY_DISCOVERY_INJECTION_ROTATION_DAYS = 21
# 待发现账号进 D 桶后如果仍长期没有 reset_at，逐日后移，避免一直留在前排被 CPA 反复打。
DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_ENABLED = True
DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_AFTER_HOURS = 24
DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_MAX_DAYS = len(PRIORITY_DAY_BUCKETS) - 1
# 非紧急 priority 写回限速，避免每日 priority-only 同步把同一账号反复改来改去。
# 401/额度耗尽/额度恢复等保护性变更会绕过该限制。
DEFAULT_PRIORITY_WRITE_LIMIT_ENABLED = True
DEFAULT_PRIORITY_WRITE_LIMIT_PER_DAY = 2
DEFAULT_PRIORITY_WRITE_LIMIT_WINDOW_HOURS = 24
# 风控保护模式：异常熔断 + 自动降速 + 单账号触达上限 + 短期隔离。
DEFAULT_RISK_GUARD_ENABLED = True
DEFAULT_RISK_GUARD_TOUCH_LIMIT_PER_DAY = 3
DEFAULT_RISK_GUARD_TOUCH_WINDOW_HOURS = 24
DEFAULT_RISK_GUARD_CIRCUIT_MIN_CHECKED = 20
DEFAULT_RISK_GUARD_DEGRADE_RATIO_PERCENT = 35
DEFAULT_RISK_GUARD_CIRCUIT_RATIO_PERCENT = 60
DEFAULT_RISK_GUARD_COOLDOWN_MINUTES = 6 * 60
DEFAULT_RISK_GUARD_DEGRADED_DISCOVERY_LIMIT = 5
DEFAULT_RISK_GUARD_DEGRADED_WORKERS = 1
DEFAULT_RISK_GUARD_QUARANTINE_DAYS = 3
# 高风险批量检查先跑 canary 小批次；异常比例偏高时停止本轮，避免一次性触达过多账号。
DEFAULT_RISK_GUARD_CANARY_ENABLED = True
DEFAULT_RISK_GUARD_CANARY_SIZE = 5
DEFAULT_RISK_GUARD_CANARY_MIN_CANDIDATES = 20
DEFAULT_RISK_GUARD_CANARY_BAD_RATIO_PERCENT = 40
# 自动调度加随机错峰，避免多面板/多任务在固定秒点同时触发。
DEFAULT_AUTO_TASK_JITTER_ENABLED = True
DEFAULT_AUTO_TASK_JITTER_MIN_SECONDS = 30
DEFAULT_AUTO_TASK_JITTER_MAX_SECONDS = 5 * 60
# 缺 reset_at 的发现层账号只做“慢探测”：低频、小批量、低并发，目标是补齐 reset_at，
# 不是重新开启大规模额度扫号。
DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_ENABLED = True
DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_INTERVAL_MINUTES = 4 * 60
DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_LIMIT = 25
DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_WORKERS = 2
DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_AGE_HOURS = 6
DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_RETRY_HOURS = 24
DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_COOLDOWN_DAYS = 0


def _now_ts():
    return int(time.time())


def _priority_reset_from_usage(text):
    raw = str(text or "")
    marker = "重置:"
    idx = raw.find(marker)
    if idx < 0:
        return 0
    candidate = raw[idx + len(marker):].strip()
    if "|" in candidate:
        candidate = candidate.split("|", 1)[0].strip()
    if not candidate:
        return 0
    try:
        dt = datetime.strptime(candidate, PRIORITY_DATE_FMT)
    except Exception:
        return 0
    try:
        return int(dt.replace(tzinfo=PRIORITY_SHANGHAI_TZ).timestamp())
    except Exception:
        return 0


def _priority_group_from_reset_at(reset_at, now_ts=None):
    try:
        reset_ts = int(reset_at or 0)
    except Exception:
        reset_ts = 0
    if reset_ts <= 0:
        return "reset_at_missing"
    now_dt = datetime.fromtimestamp(int(now_ts or time.time()), PRIORITY_SHANGHAI_TZ)
    target_dt = datetime.fromtimestamp(reset_ts, PRIORITY_SHANGHAI_TZ)
    day_diff = (target_dt.date() - now_dt.date()).days
    bucket_index = max(0, min(len(PRIORITY_DAY_BUCKETS) - 1, int(day_diff)))
    return PRIORITY_DAY_BUCKETS[bucket_index]


def _priority_bias_map(value):
    if not isinstance(value, dict):
        return {}
    out = {}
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


def _priority_bias_for_name_account(value, name="", account=""):
    bias_map = _priority_bias_map(value)
    for key in (str(name or "").strip(), str(account or "").strip()):
        if key and key in bias_map:
            return int(bias_map[key])
    return 0


def _priority_offset_from_reset_at(reset_at):
    try:
        target_dt = datetime.fromtimestamp(int(reset_at or 0), PRIORITY_SHANGHAI_TZ)
    except Exception:
        return 0
    seconds_of_day = target_dt.hour * 3600 + target_dt.minute * 60 + target_dt.second
    scaled = int((seconds_of_day * PRIORITY_DETAIL_MAX_OFFSET) / max(1, SECONDS_PER_DAY - 1))
    return max(0, min(PRIORITY_DETAIL_MAX_OFFSET, scaled))


def _normalize_priority_reset_window_minutes(value, default=DEFAULT_PRIORITY_RESET_WINDOW_MINUTES):
    try:
        minutes = int(value)
    except Exception:
        minutes = int(default)
    if minutes <= 0:
        minutes = int(default)
    return max(1, min(24 * 60, minutes))


def _priority_windowed_offset_from_reset_at(reset_at, window_minutes=DEFAULT_PRIORITY_RESET_WINDOW_MINUTES):
    try:
        target_dt = datetime.fromtimestamp(int(reset_at or 0), PRIORITY_SHANGHAI_TZ)
    except Exception:
        return 0
    window_seconds = _normalize_priority_reset_window_minutes(window_minutes) * 60
    seconds_of_day = target_dt.hour * 3600 + target_dt.minute * 60 + target_dt.second
    window_start = (seconds_of_day // max(60, window_seconds)) * max(60, window_seconds)
    scaled = int((window_start * PRIORITY_DETAIL_MAX_OFFSET) / max(1, SECONDS_PER_DAY - 1))
    return max(0, min(PRIORITY_DETAIL_MAX_OFFSET, scaled))


def _priority_scale_offset(raw_offset, max_offset):
    raw = _i(raw_offset, 0, 0, PRIORITY_DETAIL_MAX_OFFSET)
    limit = _i(max_offset, 0, 0, PRIORITY_DETAIL_MAX_OFFSET)
    if limit <= 0:
        return 0
    return int((raw * limit) / max(1, PRIORITY_DETAIL_MAX_OFFSET))


def _credential_membership_tier(name="", account="", *extra_texts):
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


def _healthy_priority_offset(row, reset_at, bias=0):
    tier = _credential_membership_tier(
        row.get("name"),
        row.get("account"),
        row.get("usage"),
        row.get("status"),
    )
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
        primary_used = row.get("primary_used_percent")
        weekly_used = row.get("individual_used_percent")
        primary_reset_at = _i(row.get("primary_reset_at"), 0, 0, 10 ** 10)
        weekly_reset_at = _i(row.get("individual_reset_at"), 0, 0, 10 ** 10)
        if primary_used is not None:
            detail += _i(round(float(primary_used) * 70), 0, 0, 7_000)
        else:
            detail += _priority_scale_offset(_priority_offset_from_reset_at(primary_reset_at or reset_at), 3_500)
        if weekly_used is not None:
            detail += _i(round(float(weekly_used) * 90), 0, 0, 9_000)
        else:
            detail += _priority_scale_offset(_priority_offset_from_reset_at(weekly_reset_at or reset_at), 4_500)
        detail += _priority_scale_offset(_priority_offset_from_reset_at(primary_reset_at or reset_at), 2_500)
        detail = min(detail_budget, detail)
    else:
        detail = _priority_scale_offset(_priority_offset_from_reset_at(reset_at), detail_budget)
    offset = class_offset + detail - int(bias or 0)
    return max(0, min(PRIORITY_DETAIL_MAX_OFFSET, offset))


def _priority_group_from_value(value):
    try:
        desired = int(value if value is not None else 0)
    except Exception:
        return ""
    for bucket in PRIORITY_DAY_BUCKETS:
        ceiling = _priority_value_for_group(bucket)
        floor = ceiling - PRIORITY_DETAIL_MAX_OFFSET
        if floor <= desired <= ceiling:
            return bucket
    if desired == PRIORITY_RESET_MISSING:
        return "reset_at_missing"
    if desired == PRIORITY_QUOTA:
        return "quota_exhausted"
    return ""


def _priority_injected_bucket_from_value(group, priority_value):
    if str(group or "").strip() != "reset_at_missing":
        return ""
    try:
        desired = int(priority_value if priority_value is not None else 0)
    except Exception:
        desired = 0
    if desired <= PRIORITY_RESET_MISSING:
        return ""
    bucket = _priority_group_from_value(desired)
    return bucket if bucket in PRIORITY_DAY_BUCKETS else ""


def _priority_effective_group(group, priority_value=None):
    injected_bucket = _priority_injected_bucket_from_value(group, priority_value)
    return injected_bucket or str(group or "").strip()


def _priority_effective_label(group, priority_value=None):
    injected_bucket = _priority_injected_bucket_from_value(group, priority_value)
    if injected_bucket:
        return f"发现-{injected_bucket.upper()}"
    return _priority_group_label(group)


def _priority_value_for_group(group, reset_at=None, bias=0, window_minutes=DEFAULT_PRIORITY_RESET_WINDOW_MINUTES):
    key = str(group or "").strip()
    if key in PRIORITY_DAY_BUCKETS:
        base = PRIORITY_DAY_BASE - (PRIORITY_DAY_BUCKETS.index(key) * PRIORITY_DAY_STEP)
        if reset_at:
            # 同一天内按粗时间窗口分 priority：窗口内同优先级，窗口间仍有先后。
            offset = _priority_windowed_offset_from_reset_at(reset_at, window_minutes) - int(bias or 0)
            offset = max(0, min(PRIORITY_DETAIL_MAX_OFFSET, offset))
            return base - offset
        return base
    if key == "reset_at_missing":
        return PRIORITY_RESET_MISSING
    if key == "quota_exhausted":
        return PRIORITY_QUOTA
    return 0


def _priority_adaptive_rotation_config(conf):
    conf = conf or {}
    min_size = _i(
        conf.get("priority_rotation_bucket_min_size", conf.get("rotation_bucket_min_size", conf.get("min_size"))),
        DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE,
        1,
        10000,
    )
    max_size = _i(
        conf.get("priority_rotation_bucket_max_size", conf.get("rotation_bucket_max_size", conf.get("max_size"))),
        DEFAULT_PRIORITY_ROTATION_BUCKET_MAX_SIZE,
        1,
        10000,
    )
    if max_size < min_size:
        max_size = min_size
    return {
        "enabled": _b(conf.get(
            "priority_adaptive_rotation_enabled",
            conf.get("adaptive_rotation_enabled", conf.get("enabled", DEFAULT_PRIORITY_ADAPTIVE_ROTATION_ENABLED)),
        )),
        "min_size": min_size,
        "max_size": max_size,
        "target_buckets": _i(
            conf.get("priority_rotation_target_buckets", conf.get("rotation_target_buckets", conf.get("target_buckets"))),
            DEFAULT_PRIORITY_ROTATION_TARGET_BUCKETS,
            1,
            1000,
        ),
    }


def _priority_discovery_cooldown_config(conf):
    conf = conf or {}
    return {
        "enabled": _b(conf.get(
            "priority_discovery_cooldown_enabled",
            conf.get("discovery_cooldown_enabled", conf.get("enabled", DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_ENABLED)),
        )),
        "after_hours": _i(
            conf.get("priority_discovery_cooldown_after_hours", conf.get("discovery_cooldown_after_hours", conf.get("after_hours"))),
            DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_AFTER_HOURS,
            1,
            24 * 30,
        ),
        "max_days": _i(
            conf.get("priority_discovery_cooldown_max_days", conf.get("discovery_cooldown_max_days", conf.get("max_days"))),
            DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_MAX_DAYS,
            0,
            365,
        ),
    }


def _priority_rotation_bucket_size(total, conf):
    total = _i(total, 0, 0, 10 ** 9)
    if total <= 0:
        return 0
    bucket_count = _priority_rotation_bucket_count(total, conf)
    if bucket_count <= 0:
        return 0
    return (total + bucket_count - 1) // bucket_count


def _priority_rotation_bucket_count(total, conf):
    total = _i(total, 0, 0, 10 ** 9)
    if total <= 0:
        return 0
    cfg = _priority_adaptive_rotation_config(conf)
    min_size = int(cfg["min_size"])
    max_size = int(cfg["max_size"])
    if total <= min_size:
        return 1
    min_bucket_count = (total + max_size - 1) // max_size
    max_bucket_count = max(1, total // min_size)
    target_count = min(int(cfg["target_buckets"]), max_bucket_count)
    return max(min_bucket_count, target_count)


def _priority_rotation_group_for_index(bucket_index):
    idx = _i(bucket_index, 0, 0, 10 ** 9)
    if idx < len(PRIORITY_DAY_BUCKETS):
        return PRIORITY_DAY_BUCKETS[idx]
    return PRIORITY_DAY_BUCKETS[-1]


def _priority_rotation_priority_for_index(bucket_index):
    idx = _i(bucket_index, 0, 0, 10 ** 9)
    if idx < len(PRIORITY_DAY_BUCKETS):
        return _priority_value_for_group(PRIORITY_DAY_BUCKETS[idx])
    # 超过 D0~D6 后继续在 D6 桶内向后排，但始终高于待发现基线。
    overflow = idx - (len(PRIORITY_DAY_BUCKETS) - 1)
    return max(PRIORITY_RESET_MISSING + 1, _priority_value_for_group(PRIORITY_DAY_BUCKETS[-1]) - overflow)


def _priority_rotation_sort_key(item):
    reset_at = _i(item.get("reset_at"), 0, 0, 10 ** 10)
    primary_reset_at = _i(item.get("primary_reset_at"), 0, 0, 10 ** 10)
    individual_reset_at = _i(item.get("individual_reset_at"), 0, 0, 10 ** 10)
    candidates = [ts for ts in (reset_at, primary_reset_at, individual_reset_at) if ts > 0]
    sort_at = min(candidates) if candidates else 0
    if sort_at <= 0:
        sort_at = (
            _i(item.get("updated_at"), 0, 0, 10 ** 10)
            or _i(item.get("last_seen_at"), 0, 0, 10 ** 10)
            or _i(item.get("first_seen_at"), 0, 0, 10 ** 10)
        )
    return (
        sort_at if sort_at > 0 else 10 ** 10,
        _i(item.get("last_seen_at"), 0, 0, 10 ** 10),
        str(item.get("name") or ""),
        str(item.get("account") or ""),
    )


def _priority_discovery_cooldown_anchor(item, now_ts=None):
    now_ts = _i(now_ts or _now_ts(), _now_ts(), 0, 10 ** 10)
    stored = _i(item.get("discovery_injected_at"), 0, 0, 10 ** 10)
    if stored > 0:
        return min(stored, now_ts)
    # 兼容升级前已经在“发现-D桶”的凭证：用上次 priority 写入/状态更新时间作为入桶锚点。
    # 新进入分桶的凭证没有 previous_discovery_bucket，会从当前时刻开始计冷却。
    previous_bucket = str(item.get("previous_discovery_bucket") or "").strip()
    if previous_bucket in PRIORITY_DAY_BUCKETS:
        for key in ("last_priority_applied_at", "updated_at", "last_seen_at", "first_seen_at"):
            ts = _i(item.get(key), 0, 0, 10 ** 10)
            if ts > 0:
                return min(ts, now_ts)
    return now_ts


def _priority_discovery_cooldown_days(item, conf, now_ts=None):
    cfg = _priority_discovery_cooldown_config(conf)
    if not cfg["enabled"]:
        return 0
    now_ts = _i(now_ts or _now_ts(), _now_ts(), 0, 10 ** 10)
    anchor = _priority_discovery_cooldown_anchor(item, now_ts=now_ts)
    age_seconds = max(0, now_ts - anchor)
    after_seconds = max(1, int(cfg["after_hours"]) * 3600)
    days = age_seconds // after_seconds
    return max(0, min(int(cfg["max_days"]), int(days)))


def _priority_discovery_cooldown_index(item, base_bucket_index, bucket_count, conf, now_ts=None):
    """Return the bucket index after daily discovery cooldown and annotate item."""
    now_ts = _i(now_ts or _now_ts(), _now_ts(), 0, 10 ** 10)
    base_idx = _i(base_bucket_index, 0, 0, 10 ** 9)
    anchor = _priority_discovery_cooldown_anchor(item, now_ts=now_ts)
    item["discovery_injected_at"] = int(anchor)
    days = _priority_discovery_cooldown_days({**item, "discovery_injected_at": anchor}, conf, now_ts=now_ts)
    # 即使健康总量很小只切 1 个数量桶，也允许待发现账号按 D0->D6 逐日后移；
    # 健康总量很大时则最多后移到当前数量分桶的末端。
    max_index = max(_i(bucket_count, 1, 1, 10 ** 9) - 1, len(PRIORITY_DAY_BUCKETS) - 1)
    target_idx = min(max_index, base_idx + int(days))
    target_bucket = _priority_rotation_group_for_index(target_idx)
    item["discovery_cooldown_days"] = int(days)
    item["discovery_cooldown_bucket"] = target_bucket if days > 0 else ""
    item["discovery_cooldown_applied"] = bool(days > 0 and target_idx > base_idx)
    return target_idx


def _apply_priority_adaptive_rotation(records, conf):
    """Coalesce healthy credentials into size-based priority buckets.

    CPA picks by exact priority first.  If exact priorities are too fragmented, a single
    credential can be hammered repeatedly.  This pass sorts healthy known-reset and
    eligible discovery credentials by reset/update time, then gives every 50~100
    credentials the same exact priority.
    """
    cfg = _priority_adaptive_rotation_config(conf)
    if not cfg["enabled"] or not records:
        return {"enabled": bool(cfg["enabled"]), "bucket_size": 0, "bucket_count": 0, "healthy_known": 0}

    healthy = [
        item for item in (records or [])
        if str(item.get("priority_group") or "").strip() in PRIORITY_DAY_BUCKETS
        or (
            str(item.get("priority_group") or "").strip() == "reset_at_missing"
            and bool(item.get("discovery_injection_eligible"))
        )
    ]
    total = len(healthy)
    bucket_size = _priority_rotation_bucket_size(total, conf)
    bucket_count = _priority_rotation_bucket_count(total, conf)
    if total <= 0 or bucket_size <= 0 or bucket_count <= 0:
        return {"enabled": True, "bucket_size": 0, "bucket_count": 0, "healthy_known": total}

    now_ts = _now_ts()
    healthy.sort(key=_priority_rotation_sort_key)
    for index, item in enumerate(healthy):
        bucket_index = min(bucket_count - 1, (index * bucket_count) // total)
        raw_group = str(item.get("priority_group") or "").strip()
        if raw_group == "reset_at_missing":
            bucket_index = _priority_discovery_cooldown_index(item, bucket_index, bucket_count, conf, now_ts=now_ts)
        group = _priority_rotation_group_for_index(bucket_index)
        if raw_group == "reset_at_missing":
            item["discovery_injected"] = True
            item["discovery_bucket"] = group
            item["discovery_slot"] = 0
        else:
            item["priority_group"] = group
            item["discovery_injected_at"] = 0
            item["discovery_cooldown_days"] = 0
            item["discovery_cooldown_bucket"] = ""
            item["discovery_cooldown_applied"] = False
        item["priority_desired"] = _priority_rotation_priority_for_index(bucket_index)
        item["priority_rotation_bucket_index"] = bucket_index
        item["priority_rotation_bucket_size"] = bucket_size

    for item in records:
        if not (
            str(item.get("priority_group") or "").strip() == "reset_at_missing"
            and bool(item.get("discovery_injected"))
        ):
            item["discovery_injected_at"] = 0
            item["discovery_cooldown_days"] = 0
            item["discovery_cooldown_bucket"] = ""
            item["discovery_cooldown_applied"] = False

    return {
        "enabled": True,
        "bucket_size": bucket_size,
        "bucket_count": bucket_count,
        "healthy_known": total,
    }


def _priority_discovery_injection_config(conf):
    conf = conf or {}
    return {
        "enabled": _b(conf.get(
            "priority_discovery_injection_enabled",
            conf.get("enabled", DEFAULT_PRIORITY_DISCOVERY_INJECTION_ENABLED),
        )),
        "ratio_percent": _i(
            conf.get("priority_discovery_injection_ratio_percent", conf.get("ratio_percent")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_RATIO_PERCENT,
            0,
            100,
        ),
        "min_per_bucket": _i(
            conf.get("priority_discovery_injection_min_per_bucket", conf.get("min_per_bucket")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_MIN_PER_BUCKET,
            0,
            1000,
        ),
        "max_per_bucket": _i(
            conf.get("priority_discovery_injection_max_per_bucket", conf.get("max_per_bucket")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_MAX_PER_BUCKET,
            0,
            1000,
        ),
        "slots_per_bucket": _i(
            conf.get("priority_discovery_injection_slots_per_bucket", conf.get("slots_per_bucket")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET,
            1,
            16,
        ),
        "rotation_days": _i(
            conf.get("priority_discovery_injection_rotation_days", conf.get("rotation_days")),
            DEFAULT_PRIORITY_DISCOVERY_INJECTION_ROTATION_DAYS,
            1,
            365,
        ),
    }


def _priority_discovery_hash(panel_id, name, account=""):
    raw = f"{str(panel_id or '').strip()}\n{str(name or '').strip()}\n{str(account or '').strip()}".encode("utf-8")
    return int.from_bytes(hashlib.sha256(raw).digest()[:8], "big", signed=False)


def _priority_discovery_slot_priority(bucket, slot_index=0, slots_per_bucket=DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET):
    """Priority for a reset_at_missing credential injected at the tail of a D bucket."""
    key = str(bucket or "").strip()
    if key not in PRIORITY_DAY_BUCKETS:
        return PRIORITY_RESET_MISSING
    slots = _i(slots_per_bucket, DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET, 1, 16)
    slot = _i(slot_index, 0, 0, slots - 1)
    next_floor = PRIORITY_DAY_BASE - ((PRIORITY_DAY_BUCKETS.index(key) + 1) * PRIORITY_DAY_STEP)
    # 使用非常小的尾部 margin：高于下一桶/发现层，但基本低于同桶所有已知 reset_at 账号。
    return int(next_floor + max(1, slots - slot))


def _apply_priority_discovery_injection(records, conf, panel_id):
    """Low-risk discovery layer injection.

    - Keeps priority_group as reset_at_missing for statistics and later recovery.
    - Only changes desired_priority for a bounded batch of healthy unknown-reset accounts.
    - Uses the same 50~100 sized exact-priority buckets as known healthy credentials.
    - Never touches 401/quota/disabled/standby records.
    """
    cfg = _priority_discovery_injection_config(conf)
    if not records:
        return {"enabled": bool(cfg["enabled"]), "injected": 0, "by_bucket": {}}
    if not cfg["enabled"] or cfg["max_per_bucket"] <= 0:
        for item in records:
            item["discovery_injected_at"] = 0
            item["discovery_cooldown_days"] = 0
            item["discovery_cooldown_bucket"] = ""
            item["discovery_cooldown_applied"] = False
        return {"enabled": bool(cfg["enabled"]), "injected": 0, "by_bucket": {}}

    known_counts = {bucket: 0 for bucket in PRIORITY_DAY_BUCKETS}
    known_total = 0
    candidates = []
    for item in records:
        group = str(item.get("priority_group") or "").strip()
        if group in known_counts:
            known_counts[group] += 1
            known_total += 1
            continue
        if group != "reset_at_missing" or not bool(item.get("discovery_injection_eligible")):
            continue
        digest = _priority_discovery_hash(panel_id, item.get("name"), item.get("account"))
        item["_discovery_hash"] = digest
        candidates.append(item)

    injected = 0
    by_bucket = {bucket: 0 for bucket in PRIORITY_DAY_BUCKETS}
    if not candidates:
        for item in records:
            item["discovery_injected_at"] = 0
            item["discovery_cooldown_days"] = 0
            item["discovery_cooldown_bucket"] = ""
            item["discovery_cooldown_applied"] = False
        return {"enabled": True, "injected": 0, "by_bucket": by_bucket}

    ratio_cap = (known_total * int(cfg["ratio_percent"]) + 99) // 100 if known_total > 0 else 0
    # 轮转目标：发现层很多时，不只按比例加一点，而是按目标天数推进一轮。
    rotation_cap = (len(candidates) + int(cfg["rotation_days"]) - 1) // int(cfg["rotation_days"])
    peer_bucket_size = _priority_rotation_bucket_size(max(known_total + len(candidates), len(candidates)), conf)
    if peer_bucket_size <= 0:
        peer_bucket_size = max(1, int(cfg["min_per_bucket"]) or len(candidates))
    cap = max(int(cfg["min_per_bucket"]), ratio_cap, rotation_cap, peer_bucket_size)
    cap = min(int(cfg["max_per_bucket"]), cap, len(candidates))
    if cap < len(candidates) and cap > peer_bucket_size and peer_bucket_size > 0:
        cap = max(peer_bucket_size, (cap // peer_bucket_size) * peer_bucket_size)
    if cap <= 0:
        for item in records:
            item["discovery_injected_at"] = 0
            item["discovery_cooldown_days"] = 0
            item["discovery_cooldown_bucket"] = ""
            item["discovery_cooldown_applied"] = False
        return {"enabled": True, "injected": 0, "by_bucket": by_bucket}

    candidates.sort(
        key=lambda x: (
            _i(x.get("last_priority_applied_at"), 0, 0, 10 ** 10),
            _i(x.get("first_seen_at"), 0, 0, 10 ** 10) or _i(x.get("last_seen_at"), 0, 0, 10 ** 10),
            int(x.get("_discovery_hash") or 0),
        )
    )

    known_bucket_count = (known_total + peer_bucket_size - 1) // peer_bucket_size if known_total > 0 else 0
    slots = int(cfg["slots_per_bucket"])
    now_ts = _now_ts()
    for index, item in enumerate(candidates[:cap]):
        discovery_block = index // max(1, peer_bucket_size)
        # 优先贴到当前/下一批健康桶尾部，让待发现账号真实参与轮询，同时不单独形成 1~5 个小优先级。
        target_index = discovery_block if known_bucket_count <= 0 else min(discovery_block, max(0, known_bucket_count - 1))
        target_index = _priority_discovery_cooldown_index(item, target_index, max(known_bucket_count, 1), conf, now_ts=now_ts)
        bucket = _priority_rotation_group_for_index(target_index)
        slot = 0 if slots <= 1 else (int(item.get("_discovery_hash") or 0) % slots)
        item["priority_desired"] = _priority_discovery_slot_priority(bucket, slot, slots)
        item["discovery_injected"] = True
        item["discovery_bucket"] = bucket
        item["discovery_slot"] = int(slot)
        injected += 1
        by_bucket[bucket] = int(by_bucket.get(bucket) or 0) + 1
    for item in records:
        if not (
            str(item.get("priority_group") or "").strip() == "reset_at_missing"
            and bool(item.get("discovery_injected"))
        ):
            item["discovery_injected_at"] = 0
            item["discovery_cooldown_days"] = 0
            item["discovery_cooldown_bucket"] = ""
            item["discovery_cooldown_applied"] = False
    return {"enabled": True, "injected": injected, "by_bucket": by_bucket}


def _priority_group_label(group):
    key = str(group or "").strip()
    if key in PRIORITY_DAY_BUCKETS:
        return key.upper()
    if key == "quota_exhausted":
        return "额度低层"
    if key == "reset_at_missing":
        return "发现层"
    if key == "invalid_401":
        return "401"
    return "-"


def _normalize_401_reason_kind(value):
    raw = str(value or "").strip().lower()
    if raw in REVIEW_401_REASON_LABELS:
        return raw
    return "unknown"


def _normalize_reason_kind_list(value, default=()):
    if value is None:
        raw_items = list(default or ())
    elif isinstance(value, (list, tuple, set)):
        raw_items = list(value)
    else:
        raw_items = str(value or "").replace(",", "\n").splitlines()
    out = []
    seen = set()
    for item in raw_items:
        normalized = _normalize_401_reason_kind(item)
        if normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


def _normalize_disabled_reason_kind(value, source=""):
    raw = str(value or "").strip().lower()
    if raw in DISABLED_REASON_LABELS:
        return raw
    source_key = str(source or "").strip().lower()
    if source_key == "auto_quota_close":
        return "quota_exhausted"
    if source_key == "target_overflow_close":
        return "target_overflow"
    if source_key == "manual_close":
        return "manual_close"
    return "unknown"


def _delete_history_path(config_path):
    shared_dir = "/data"
    if os.path.isdir(shared_dir) and os.access(shared_dir, os.W_OK):
        return os.path.join(shared_dir, DELETE_HISTORY_FILENAME)
    base_dir = os.path.dirname(os.path.abspath(str(config_path))) if config_path else os.getcwd()
    return os.path.join(base_dir, "data", DELETE_HISTORY_FILENAME)


def _review_401_path(config_path):
    shared_dir = "/data"
    if os.path.isdir(shared_dir) and os.access(shared_dir, os.W_OK):
        return os.path.join(shared_dir, REVIEW_401_FILENAME)
    base_dir = os.path.dirname(os.path.abspath(str(config_path))) if config_path else os.getcwd()
    return os.path.join(base_dir, "data", REVIEW_401_FILENAME)


def _disabled_reason_path(config_path):
    shared_dir = "/data"
    if os.path.isdir(shared_dir) and os.access(shared_dir, os.W_OK):
        return os.path.join(shared_dir, DISABLED_REASON_FILENAME)
    base_dir = os.path.dirname(os.path.abspath(str(config_path))) if config_path else os.getcwd()
    return os.path.join(base_dir, "data", DISABLED_REASON_FILENAME)


def _quota_check_runtime_path(config_path):
    shared_dir = "/data"
    if os.path.isdir(shared_dir) and os.access(shared_dir, os.W_OK):
        return os.path.join(shared_dir, QUOTA_CHECK_RUNTIME_FILENAME)
    base_dir = os.path.dirname(os.path.abspath(str(config_path))) if config_path else os.getcwd()
    return os.path.join(base_dir, "data", QUOTA_CHECK_RUNTIME_FILENAME)


def _email_stats_path(config_path):
    shared_dir = "/data"
    if os.path.isdir(shared_dir) and os.access(shared_dir, os.W_OK):
        return os.path.join(shared_dir, EMAIL_STATS_FILENAME)
    base_dir = os.path.dirname(os.path.abspath(str(config_path))) if config_path else os.getcwd()
    return os.path.join(base_dir, "data", EMAIL_STATS_FILENAME)


def _empty_delete_history():
    return {
        "version": DELETE_HISTORY_SCHEMA_VERSION,
        "tracking_started_at": _now_ts(),
        "events": [],
    }


def _empty_review_401_payload():
    return {
        "version": 1,
        "entries": [],
    }


def _review_401_observed_stable(item, now_ts=None):
    if not isinstance(item, dict):
        return False
    status = str(item.get("last_recovery_status") or "").strip().lower()
    if status == REVIEW_401_STABLE_STATUS:
        return True
    if status != REVIEW_401_OBSERVE_STATUS:
        return False
    now = int(now_ts or _now_ts())
    observe_until = _i(item.get("observe_until"), 0, 0, 10 ** 10)
    success_count = _i(item.get("observed_success_count"), 0, 0, 10 ** 9)
    return observe_until > 0 and now >= observe_until and success_count >= REVIEW_401_OBSERVE_SUCCESS_REQUIRED


def _empty_disabled_reason_payload():
    return {
        "version": DISABLED_REASON_SCHEMA_VERSION,
        "entries": [],
    }


def _empty_quota_check_runtime_payload():
    return {
        "version": QUOTA_CHECK_RUNTIME_SCHEMA_VERSION,
        "panels": {},
    }


def _read_quota_check_runtime_unlocked(path):
    empty = _empty_quota_check_runtime_payload()
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return empty
    if not isinstance(data, dict):
        return empty
    panels = data.get("panels")
    if not isinstance(panels, dict):
        panels = {}
    return {
        "version": QUOTA_CHECK_RUNTIME_SCHEMA_VERSION,
        "panels": panels,
    }


def _ensure_quota_check_runtime_file(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with QUOTA_CHECK_RUNTIME_LOCK:
        data = _read_quota_check_runtime_unlocked(path)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)


def _normalize_delete_event(item):
    if not isinstance(item, dict):
        return None
    count = _i(item.get("count"), 0, 0, 10 ** 9)
    if count <= 0:
        return None
    source = str(item.get("source") or "").strip() or "manual_delete"
    ts = _i(item.get("ts"), 0, 0, 10 ** 10) or _now_ts()
    return {
        "ts": ts,
        "panel_id": str(item.get("panel_id") or "").strip(),
        "panel_name": str(item.get("panel_name") or "").strip(),
        "source": source,
        "count": count,
    }


def _read_delete_history_unlocked(path):
    payload = _empty_delete_history()
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            payload["version"] = _i(raw.get("version"), DELETE_HISTORY_SCHEMA_VERSION, 1, 999)
            payload["tracking_started_at"] = _i(raw.get("tracking_started_at"), payload["tracking_started_at"], 0, 10 ** 10)
            events = []
            for item in raw.get("events") or []:
                normalized = _normalize_delete_event(item)
                if normalized:
                    events.append(normalized)
            payload["events"] = events[-DELETE_HISTORY_MAX_EVENTS:]
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return payload


def _write_delete_history_unlocked(path, payload):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp_path, path)


def _read_review_401_unlocked(path):
    payload = _empty_review_401_payload()
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            entries = []
            for item in raw.get("entries") or []:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                panel_id = str(item.get("panel_id") or "").strip()
                if not name:
                    continue
                entries.append({
                    "key": str(item.get("key") or f"{panel_id}::{name}").strip() or f"{panel_id}::{name}",
                    "panel_id": panel_id,
                    "panel_name": str(item.get("panel_name") or panel_id).strip(),
                    "name": name,
                    "account": str(item.get("account") or "").strip(),
                    "source": str(item.get("source") or "auto_401_close").strip(),
                    "reason_kind": _normalize_401_reason_kind(item.get("reason_kind") or item.get("invalid_401_kind")),
                    "reason_label": str(item.get("reason_label") or REVIEW_401_REASON_LABELS.get(_normalize_401_reason_kind(item.get("reason_kind") or item.get("invalid_401_kind")), "未分类")).strip(),
                    "reason_code": str(item.get("reason_code") or item.get("invalid_401_code") or "").strip(),
                    "reason_message": str(item.get("reason_message") or item.get("invalid_401_message") or "").strip(),
                    "first_seen_at": _i(item.get("first_seen_at"), _now_ts(), 0, 10 ** 10),
                    "last_seen_at": _i(item.get("last_seen_at"), _now_ts(), 0, 10 ** 10),
                    "last_status_code": _i(item.get("last_status_code"), 0, 0, 999),
                    "hit_count": _i(item.get("hit_count"), 1, 1, 10 ** 9),
                    "disabled": bool(item.get("disabled", True)),
                    "recovery_attempts": _i(item.get("recovery_attempts"), 0, 0, 10 ** 9),
                    "last_recovery_at": _i(item.get("last_recovery_at"), 0, 0, 10 ** 10),
                    "consecutive_fail_days": _i(item.get("consecutive_fail_days"), 0, 0, 3650),
                    "next_retry_at": _i(item.get("next_retry_at"), 0, 0, 10 ** 10),
                    "last_recovery_status": str(item.get("last_recovery_status") or "").strip(),
                    "last_recovery_message": str(item.get("last_recovery_message") or "").strip(),
                    "observe_started_at": _i(item.get("observe_started_at"), 0, 0, 10 ** 10),
                    "observe_until": _i(item.get("observe_until"), 0, 0, 10 ** 10),
                    "observed_success_count": _i(item.get("observed_success_count"), 0, 0, 10 ** 9),
                    "last_success_at": _i(item.get("last_success_at"), 0, 0, 10 ** 10),
                })
            payload["entries"] = entries
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return payload


def _write_review_401_unlocked(path, payload):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp_path, path)


def _read_disabled_reason_unlocked(path):
    payload = _empty_disabled_reason_payload()
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        if isinstance(raw, dict):
            payload["version"] = _i(raw.get("version"), DISABLED_REASON_SCHEMA_VERSION, 1, 999)
            entries = []
            for item in raw.get("entries") or []:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                panel_id = str(item.get("panel_id") or "").strip()
                if not name:
                    continue
                source = str(item.get("source") or "").strip()
                reason_kind = _normalize_disabled_reason_kind(item.get("reason_kind"), source=source)
                entries.append({
                    "key": str(item.get("key") or f"{panel_id}::{name}").strip() or f"{panel_id}::{name}",
                    "panel_id": panel_id,
                    "panel_name": str(item.get("panel_name") or panel_id).strip(),
                    "name": name,
                    "account": str(item.get("account") or "").strip(),
                    "source": source,
                    "reason_kind": reason_kind,
                    "reason_label": str(item.get("reason_label") or DISABLED_REASON_LABELS.get(reason_kind) or DISABLED_REASON_SOURCE_LABELS.get(source) or "未说明").strip(),
                    "reason_detail": str(item.get("reason_detail") or item.get("detail") or "").strip(),
                    "reason_code": str(item.get("reason_code") or "").strip(),
                    "reason_message": str(item.get("reason_message") or "").strip(),
                    "used_percent": item.get("used_percent"),
                    "primary_used_percent": item.get("primary_used_percent"),
                    "individual_used_percent": item.get("individual_used_percent"),
                    "quota_source": str(item.get("quota_source") or "").strip(),
                    "reset_at": item.get("reset_at"),
                    "first_disabled_at": _i(item.get("first_disabled_at"), _now_ts(), 0, 10 ** 10),
                    "last_disabled_at": _i(item.get("last_disabled_at"), _now_ts(), 0, 10 ** 10),
                    "last_status_code": _i(item.get("last_status_code"), 0, 0, 999),
                })
            payload["entries"] = entries
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return payload


def _write_disabled_reason_unlocked(path, payload):
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp_path, path)


def _ensure_delete_history_file(path):
    with DELETE_HISTORY_LOCK:
        payload = _read_delete_history_unlocked(path)
        if not os.path.exists(path):
            _write_delete_history_unlocked(path, payload)
        return payload


def _ensure_review_401_file(path):
    with REVIEW_401_LOCK:
        payload = _read_review_401_unlocked(path)
        if not os.path.exists(path):
            _write_review_401_unlocked(path, payload)
        return payload


def _ensure_disabled_reason_file(path):
    with DISABLED_REASON_LOCK:
        payload = _read_disabled_reason_unlocked(path)
        if not os.path.exists(path):
            _write_disabled_reason_unlocked(path, payload)
        return payload


def _append_delete_history_event(path, event):
    normalized = _normalize_delete_event(event)
    if not normalized or not path:
        return
    try:
        with DELETE_HISTORY_LOCK:
            payload = _read_delete_history_unlocked(path)
            events = list(payload.get("events") or [])
            events.append(normalized)
            payload["events"] = events[-DELETE_HISTORY_MAX_EVENTS:]
            _write_delete_history_unlocked(path, payload)
    except Exception as e:
        print(f"[cliproxy-web] 删除历史写入失败: {e}", flush=True)


def _upsert_review_401_entries(path, entries):
    cleaned = [item for item in (entries or []) if isinstance(item, dict) and str(item.get("name") or "").strip()]
    if not cleaned or not path:
        return
    now_ts = _now_ts()
    try:
        with REVIEW_401_LOCK:
            payload = _read_review_401_unlocked(path)
            by_key = {}
            for item in payload.get("entries") or []:
                by_key[str(item.get("key") or "")] = dict(item)
            for item in cleaned:
                panel_id = str(item.get("panel_id") or "").strip()
                name = str(item.get("name") or "").strip()
                key = str(item.get("key") or f"{panel_id}::{name}").strip() or f"{panel_id}::{name}"
                prev = by_key.get(key) or {}
                reason_kind = _normalize_401_reason_kind(item.get("reason_kind") or prev.get("reason_kind"))
                reason_code = str(item.get("reason_code") or prev.get("reason_code") or "").strip()
                reason_message = str(item.get("reason_message") or prev.get("reason_message") or "").strip()
                prev_reason_kind = _normalize_401_reason_kind(prev.get("reason_kind"))
                prev_reason_code = str(prev.get("reason_code") or "").strip()
                same_reason = (
                    prev_reason_kind == reason_kind
                    and prev_reason_code == reason_code
                )
                hit_count = _i(item.get("hit_count"), 0, 0, 10 ** 9)
                if hit_count <= 0:
                    hit_count = (_i(prev.get("hit_count"), 1, 1, 10 ** 9) + 1) if same_reason else 1
                next_retry_at = _i(item.get("next_retry_at"), _i(prev.get("next_retry_at"), 0, 0, 10 ** 10), 0, 10 ** 10)
                if not prev and next_retry_at <= 0:
                    next_retry_at = now_ts + REVIEW_401_RESCUE_INTERVAL_SECONDS
                last_status_code = _i(item.get("last_status_code"), _i(prev.get("last_status_code"), 0, 0, 999), 0, 999)
                # A fresh 401 invalidates any previous "observing" success state.
                incoming_401 = last_status_code == 401 or bool(item.get("reset_observation"))
                if incoming_401:
                    observe_started_at = 0
                    observe_until = 0
                    observed_success_count = 0
                    last_success_at = 0
                    last_recovery_status = str(item.get("last_recovery_status") or "").strip()
                    last_recovery_message = str(item.get("last_recovery_message") or "").strip()
                else:
                    observe_started_at = _i(item.get("observe_started_at"), _i(prev.get("observe_started_at"), 0, 0, 10 ** 10), 0, 10 ** 10)
                    observe_until = _i(item.get("observe_until"), _i(prev.get("observe_until"), 0, 0, 10 ** 10), 0, 10 ** 10)
                    observed_success_count = _i(item.get("observed_success_count"), _i(prev.get("observed_success_count"), 0, 0, 10 ** 9), 0, 10 ** 9)
                    last_success_at = _i(item.get("last_success_at"), _i(prev.get("last_success_at"), 0, 0, 10 ** 10), 0, 10 ** 10)
                    last_recovery_status = str(item.get("last_recovery_status") or prev.get("last_recovery_status") or "").strip()
                    last_recovery_message = str(item.get("last_recovery_message") or prev.get("last_recovery_message") or "").strip()
                by_key[key] = {
                    "key": key,
                    "panel_id": panel_id,
                    "panel_name": str(item.get("panel_name") or prev.get("panel_name") or panel_id).strip(),
                    "name": name,
                    "account": str(item.get("account") or prev.get("account") or "").strip(),
                    "source": str(item.get("source") or prev.get("source") or "auto_401_close").strip(),
                    "reason_kind": reason_kind,
                    "reason_label": str(item.get("reason_label") or prev.get("reason_label") or REVIEW_401_REASON_LABELS.get(reason_kind, "未分类")).strip(),
                    "reason_code": reason_code,
                    "reason_message": reason_message,
                    "first_seen_at": _i(prev.get("first_seen_at"), now_ts, 0, 10 ** 10) or now_ts,
                    "last_seen_at": _i(item.get("last_seen_at"), now_ts, 0, 10 ** 10) or now_ts,
                    "last_status_code": last_status_code,
                    "hit_count": hit_count,
                    "disabled": bool(item.get("disabled", True)),
                    "recovery_attempts": _i(item.get("recovery_attempts"), _i(prev.get("recovery_attempts"), 0, 0, 10 ** 9), 0, 10 ** 9),
                    "last_recovery_at": _i(item.get("last_recovery_at"), _i(prev.get("last_recovery_at"), 0, 0, 10 ** 10), 0, 10 ** 10),
                    "consecutive_fail_days": _i(item.get("consecutive_fail_days"), _i(prev.get("consecutive_fail_days"), 0, 0, 3650), 0, 3650),
                    "next_retry_at": next_retry_at,
                    "last_recovery_status": last_recovery_status,
                    "last_recovery_message": last_recovery_message,
                    "observe_started_at": observe_started_at,
                    "observe_until": observe_until,
                    "observed_success_count": observed_success_count,
                    "last_success_at": last_success_at,
                }
            payload["entries"] = sorted(by_key.values(), key=lambda x: (int(x.get("last_seen_at") or 0), str(x.get("key") or "")), reverse=True)
            _write_review_401_unlocked(path, payload)
    except Exception as e:
        print(f"[cliproxy-web] 401核查名单写入失败: {e}", flush=True)


def _upsert_disabled_reason_entries(path, entries):
    cleaned = [item for item in (entries or []) if isinstance(item, dict) and str(item.get("name") or "").strip()]
    if not cleaned or not path:
        return
    now_ts = _now_ts()
    try:
        with DISABLED_REASON_LOCK:
            payload = _read_disabled_reason_unlocked(path)
            by_key = {}
            for item in payload.get("entries") or []:
                by_key[str(item.get("key") or "")] = dict(item)
            for item in cleaned:
                panel_id = str(item.get("panel_id") or "").strip()
                name = str(item.get("name") or "").strip()
                source = str(item.get("source") or "").strip()
                key = str(item.get("key") or f"{panel_id}::{name}").strip() or f"{panel_id}::{name}"
                prev = by_key.get(key) or {}
                reason_kind = _normalize_disabled_reason_kind(item.get("reason_kind") or prev.get("reason_kind"), source=source or prev.get("source"))
                by_key[key] = {
                    "key": key,
                    "panel_id": panel_id,
                    "panel_name": str(item.get("panel_name") or prev.get("panel_name") or panel_id).strip(),
                    "name": name,
                    "account": str(item.get("account") or prev.get("account") or "").strip(),
                    "source": source or str(prev.get("source") or "").strip(),
                    "reason_kind": reason_kind,
                    "reason_label": str(item.get("reason_label") or prev.get("reason_label") or DISABLED_REASON_LABELS.get(reason_kind) or DISABLED_REASON_SOURCE_LABELS.get(source) or "未说明").strip(),
                    "reason_detail": str(item.get("reason_detail") or prev.get("reason_detail") or "").strip(),
                    "reason_code": str(item.get("reason_code") or prev.get("reason_code") or "").strip(),
                    "reason_message": str(item.get("reason_message") or prev.get("reason_message") or "").strip(),
                    "used_percent": item.get("used_percent") if item.get("used_percent") is not None else prev.get("used_percent"),
                    "primary_used_percent": item.get("primary_used_percent") if item.get("primary_used_percent") is not None else prev.get("primary_used_percent"),
                    "individual_used_percent": item.get("individual_used_percent") if item.get("individual_used_percent") is not None else prev.get("individual_used_percent"),
                    "quota_source": str(item.get("quota_source") or prev.get("quota_source") or "").strip(),
                    "reset_at": item.get("reset_at") if item.get("reset_at") is not None else prev.get("reset_at"),
                    "first_disabled_at": _i(prev.get("first_disabled_at"), now_ts, 0, 10 ** 10) or now_ts,
                    "last_disabled_at": _i(item.get("last_disabled_at"), now_ts, 0, 10 ** 10) or now_ts,
                    "last_status_code": _i(item.get("last_status_code"), _i(prev.get("last_status_code"), 0, 0, 999), 0, 999),
                }
            payload["entries"] = sorted(by_key.values(), key=lambda x: (int(x.get("last_disabled_at") or 0), str(x.get("key") or "")), reverse=True)
            _write_disabled_reason_unlocked(path, payload)
    except Exception as e:
        print(f"[cliproxy-web] 停用原因写入失败: {e}", flush=True)


def _remove_review_401_entries(path, panel_id, names):
    selected = set(_names(names))
    current_panel_id = str(panel_id or "").strip()
    if not selected or not path:
        return
    try:
        with REVIEW_401_LOCK:
            payload = _read_review_401_unlocked(path)
            kept = []
            for item in payload.get("entries") or []:
                item_panel_id = str(item.get("panel_id") or "").strip()
                item_name = str(item.get("name") or "").strip()
                if item_name in selected and item_panel_id == current_panel_id:
                    continue
                kept.append(item)
            payload["entries"] = kept
            _write_review_401_unlocked(path, payload)
    except Exception as e:
        print(f"[cliproxy-web] 401核查名单清理失败: {e}", flush=True)


def _update_review_401_rescue_state(path, panel_id, updates):
    if not updates or not path:
        return
    current_panel_id = str(panel_id or "").strip()
    normalized = {
        str(name or "").strip(): dict(value or {})
        for name, value in (updates or {}).items()
        if str(name or "").strip() and isinstance(value, dict)
    }
    if not normalized:
        return
    try:
        with REVIEW_401_LOCK:
            payload = _read_review_401_unlocked(path)
            changed = False
            for item in payload.get("entries") or []:
                item_panel_id = str(item.get("panel_id") or "").strip()
                item_name = str(item.get("name") or "").strip()
                if item_panel_id != current_panel_id or item_name not in normalized:
                    continue
                patch = normalized[item_name]
                for key in (
                    "recovery_attempts",
                    "last_recovery_at",
                    "consecutive_fail_days",
                    "next_retry_at",
                    "last_recovery_status",
                    "last_recovery_message",
                    "last_status_code",
                    "reason_kind",
                    "reason_label",
                    "reason_code",
                    "reason_message",
                    "last_seen_at",
                    "disabled",
                    "observe_started_at",
                    "observe_until",
                    "observed_success_count",
                    "last_success_at",
                ):
                    if key in patch:
                        item[key] = patch[key]
                        changed = True
            if changed:
                payload["entries"] = sorted(payload.get("entries") or [], key=lambda x: (int(x.get("last_seen_at") or 0), str(x.get("key") or "")), reverse=True)
                _write_review_401_unlocked(path, payload)
    except Exception as e:
        print(f"[cliproxy-web] 401救援队列更新失败: {e}", flush=True)


def _remove_disabled_reason_entries(path, panel_id, names):
    selected = set(_names(names))
    current_panel_id = str(panel_id or "").strip()
    if not selected or not path:
        return
    try:
        with DISABLED_REASON_LOCK:
            payload = _read_disabled_reason_unlocked(path)
            kept = []
            for item in payload.get("entries") or []:
                item_panel_id = str(item.get("panel_id") or "").strip()
                item_name = str(item.get("name") or "").strip()
                if item_name in selected and item_panel_id == current_panel_id:
                    continue
                kept.append(item)
            payload["entries"] = kept
            _write_disabled_reason_unlocked(path, payload)
    except Exception as e:
        print(f"[cliproxy-web] 停用原因清理失败: {e}", flush=True)


def _empty_delete_bucket(panel_id="", panel_name=""):
    return {
        "panel_id": str(panel_id or ""),
        "panel_name": str(panel_name or ""),
        "last_24h": 0,
        "last_7d": 0,
        "total": 0,
        "review_count": 0,
        "rescue_due": 0,
        "rescue_retry_later": 0,
        "rescue_over_7d": 0,
        "rescue_attempts": 0,
        "next_rescue_at": 0,
        "rescue_by_status": {},
        "review_by_reason": {key: 0 for key in REVIEW_401_REASON_LABELS},
        "by_source": {key: 0 for key in DELETE_SOURCE_LABELS},
        "last_event": None,
    }


def _public_delete_event(item):
    normalized = _normalize_delete_event(item)
    if not normalized:
        return None
    return {
        **normalized,
        "source_label": DELETE_SOURCE_LABELS.get(normalized["source"], normalized["source"]),
    }


def _merge_delete_bucket(bucket, event, now_ts):
    count = int(event.get("count") or 0)
    if count <= 0:
        return
    ts = int(event.get("ts") or 0)
    bucket["total"] += count
    if ts >= now_ts - 86400:
        bucket["last_24h"] += count
    if ts >= now_ts - 7 * 86400:
        bucket["last_7d"] += count
    source = str(event.get("source") or "").strip()
    by_source = bucket.get("by_source")
    if not isinstance(by_source, dict):
        by_source = {key: 0 for key in DELETE_SOURCE_LABELS}
        bucket["by_source"] = by_source
    if source not in by_source:
        by_source[source] = 0
    by_source[source] += count
    last_event = bucket.get("last_event")
    if not last_event or ts >= int(last_event.get("ts") or 0):
        bucket["last_event"] = _public_delete_event(event)


def _merge_last_401_event(bucket, event):
    public_event = _public_delete_event(event)
    if not public_event:
        return
    ts = int(public_event.get("ts") or 0)
    last_event = bucket.get("last_event")
    if not last_event or ts >= int(last_event.get("ts") or 0):
        bucket["last_event"] = public_event


def _merge_review_bucket(bucket, item, now_ts):
    if not isinstance(item, dict):
        return
    first_seen_at = int(item.get("first_seen_at") or item.get("last_seen_at") or 0)
    next_retry_at = _i(item.get("next_retry_at"), 0, 0, 10 ** 10)
    attempts = _i(item.get("recovery_attempts"), 0, 0, 10 ** 9)
    status = str(item.get("last_recovery_status") or "pending").strip() or "pending"
    bucket["review_count"] = int(bucket.get("review_count") or 0) + 1
    bucket["total"] = int(bucket.get("total") or 0) + 1
    bucket["rescue_attempts"] = int(bucket.get("rescue_attempts") or 0) + attempts
    if next_retry_at <= 0 or next_retry_at <= now_ts:
        bucket["rescue_due"] = int(bucket.get("rescue_due") or 0) + 1
    else:
        bucket["rescue_retry_later"] = int(bucket.get("rescue_retry_later") or 0) + 1
        current_next = int(bucket.get("next_rescue_at") or 0)
        if current_next <= 0 or next_retry_at < current_next:
            bucket["next_rescue_at"] = int(next_retry_at)
    if first_seen_at > 0 and now_ts - first_seen_at >= REVIEW_401_RESCUE_MAX_AGE_SECONDS:
        bucket["rescue_over_7d"] = int(bucket.get("rescue_over_7d") or 0) + 1
    by_status = bucket.get("rescue_by_status")
    if not isinstance(by_status, dict):
        by_status = {}
        bucket["rescue_by_status"] = by_status
    by_status[status] = int(by_status.get(status) or 0) + 1
    if first_seen_at >= now_ts - 86400:
        bucket["last_24h"] = int(bucket.get("last_24h") or 0) + 1
    if first_seen_at >= now_ts - 7 * 86400:
        bucket["last_7d"] = int(bucket.get("last_7d") or 0) + 1
    source = str(item.get("source") or "auto_401_close").strip() or "auto_401_close"
    by_source = bucket.get("by_source")
    if not isinstance(by_source, dict):
        by_source = {key: 0 for key in DELETE_SOURCE_LABELS}
        bucket["by_source"] = by_source
    if source not in by_source:
        by_source[source] = 0
    by_source[source] += 1
    review_by_reason = bucket.get("review_by_reason")
    if not isinstance(review_by_reason, dict):
        review_by_reason = {key: 0 for key in REVIEW_401_REASON_LABELS}
        bucket["review_by_reason"] = review_by_reason
    reason_kind = _normalize_401_reason_kind(item.get("reason_kind"))
    if reason_kind not in review_by_reason:
        review_by_reason[reason_kind] = 0
    review_by_reason[reason_kind] += 1


def _collect_delete_stats(path, panel_defs=None):
    panel_defs = panel_defs or {}
    with DELETE_HISTORY_LOCK:
        payload = _read_delete_history_unlocked(path)
    now_ts = _now_ts()
    global_bucket = _empty_delete_bucket()
    panels = {}
    for pid, panel in panel_defs.items():
        panel_id = str(pid or "").strip()
        panel_name = str((panel or {}).get("name") or panel_id).strip()
        if panel_id:
            panels[panel_id] = _empty_delete_bucket(panel_id, panel_name)
    public_events = []
    for event in payload.get("events") or []:
        public_event = _public_delete_event(event)
        if not public_event:
            continue
        _merge_delete_bucket(global_bucket, public_event, now_ts)
        panel_id = str(public_event.get("panel_id") or "").strip()
        if panel_id:
            bucket = panels.setdefault(panel_id, _empty_delete_bucket(panel_id, public_event.get("panel_name") or panel_id))
            if not bucket.get("panel_name") and public_event.get("panel_name"):
                bucket["panel_name"] = public_event["panel_name"]
            _merge_delete_bucket(bucket, public_event, now_ts)
        public_events.append(public_event)
    public_events.sort(key=lambda item: (int(item.get("ts") or 0), str(item.get("panel_id") or "")), reverse=True)
    return {
        "tracking_started_at": int(payload.get("tracking_started_at") or 0),
        "global": global_bucket,
        "panels": panels,
        "recent_events": public_events[:5],
    }


def _collect_401_stats(history_path, review_path, panel_defs=None):
    panel_defs = panel_defs or {}
    now_ts = _now_ts()
    global_bucket = _empty_delete_bucket()
    panels = {}
    for pid, panel in panel_defs.items():
        panel_id = str(pid or "").strip()
        panel_name = str((panel or {}).get("name") or panel_id).strip()
        if panel_id:
            panels[panel_id] = {
                **_empty_delete_bucket(panel_id, panel_name),
                "review_count": 0,
            }
    with DELETE_HISTORY_LOCK:
        history = _read_delete_history_unlocked(history_path)
    recent_events = []
    for event in history.get("events") or []:
        source = str(event.get("source") or "").strip()
        if source not in ("auto_401_delete", "auto_401_close", "auto_401_rescue_archive"):
            continue
        public_event = _public_delete_event(event)
        if not public_event:
            continue
        if source in ("auto_401_delete", "auto_401_rescue_archive"):
            _merge_delete_bucket(global_bucket, public_event, now_ts)
        else:
            _merge_last_401_event(global_bucket, public_event)
        panel_id = str(public_event.get("panel_id") or "").strip()
        if panel_id:
            bucket = panels.setdefault(panel_id, {**_empty_delete_bucket(panel_id, public_event.get("panel_name") or panel_id), "review_count": 0})
            if not bucket.get("panel_name") and public_event.get("panel_name"):
                bucket["panel_name"] = public_event["panel_name"]
            if source in ("auto_401_delete", "auto_401_rescue_archive"):
                _merge_delete_bucket(bucket, public_event, now_ts)
            else:
                _merge_last_401_event(bucket, public_event)
        recent_events.append(public_event)
    with REVIEW_401_LOCK:
        review = _read_review_401_unlocked(review_path)
    review_entries = []
    for item in review.get("entries") or []:
        review_entries.append(item)
        _merge_review_bucket(global_bucket, item, now_ts)
        panel_id = str(item.get("panel_id") or "").strip()
        if panel_id:
            bucket = panels.setdefault(panel_id, {**_empty_delete_bucket(panel_id, item.get("panel_name") or panel_id), "review_count": 0})
            _merge_review_bucket(bucket, item, now_ts)
    recent_events.sort(key=lambda item: (int(item.get("ts") or 0), str(item.get("panel_id") or "")), reverse=True)
    review_entries.sort(key=lambda item: (int(item.get("last_seen_at") or 0), str(item.get("key") or "")), reverse=True)
    return {
        "tracking_started_at": int(history.get("tracking_started_at") or 0),
        "global": global_bucket,
        "panels": panels,
        "recent_events": recent_events[:5],
        "recent_review_entries": review_entries[:8],
    }


def _collect_401_review_entries(review_path, panel_defs=None, panel_id="", reason_kind=""):
    panel_defs = panel_defs or {}
    target_panel_id = str(panel_id or "").strip()
    target_reason_kind = _normalize_401_reason_kind(reason_kind) if str(reason_kind or "").strip() else ""
    with REVIEW_401_LOCK:
        review = _read_review_401_unlocked(review_path)
    entries = []
    for item in review.get("entries") or []:
        current_panel_id = str(item.get("panel_id") or "").strip()
        if target_panel_id and current_panel_id != target_panel_id:
            continue
        current_reason_kind = _normalize_401_reason_kind(item.get("reason_kind"))
        if target_reason_kind and current_reason_kind != target_reason_kind:
            continue
        panel_name = str(item.get("panel_name") or ((panel_defs.get(current_panel_id) or {}).get("name")) or current_panel_id).strip()
        entries.append({
            "key": str(item.get("key") or "").strip(),
            "panel_id": current_panel_id,
            "panel_name": panel_name,
            "name": str(item.get("name") or "").strip(),
            "account": str(item.get("account") or "").strip(),
            "source": str(item.get("source") or "auto_401_close").strip(),
            "reason_kind": current_reason_kind,
            "reason_label": str(item.get("reason_label") or REVIEW_401_REASON_LABELS.get(current_reason_kind, "未分类")).strip(),
            "reason_code": str(item.get("reason_code") or "").strip(),
            "reason_message": str(item.get("reason_message") or "").strip(),
            "first_seen_at": _i(item.get("first_seen_at"), 0, 0, 10 ** 10),
            "last_seen_at": _i(item.get("last_seen_at"), 0, 0, 10 ** 10),
            "last_status_code": _i(item.get("last_status_code"), 0, 0, 999),
            "disabled": bool(item.get("disabled", True)),
            "recovery_attempts": _i(item.get("recovery_attempts"), 0, 0, 10 ** 9),
            "last_recovery_at": _i(item.get("last_recovery_at"), 0, 0, 10 ** 10),
            "consecutive_fail_days": _i(item.get("consecutive_fail_days"), 0, 0, 3650),
            "next_retry_at": _i(item.get("next_retry_at"), 0, 0, 10 ** 10),
            "last_recovery_status": str(item.get("last_recovery_status") or "").strip(),
            "last_recovery_message": str(item.get("last_recovery_message") or "").strip(),
        })
    entries.sort(key=lambda x: (int(x.get("last_seen_at") or 0), str(x.get("key") or "")), reverse=True)
    return entries


def _empty_quota_bucket(panel_id="", panel_name=""):
    return {
        "panel_id": str(panel_id or ""),
        "panel_name": str(panel_name or ""),
        "invalid_quota": 0,
        "pending_recovery": 0,
        "reset_known": 0,
        "due_now": 0,
        "standby_quota": 0,
        "next_reset_at": 0,
        "next_recovery_at": 0,
        "auto_recover_enabled": False,
    }


def _merge_quota_bucket(bucket, item):
    if not isinstance(item, dict):
        return
    for key in ("invalid_quota", "pending_recovery", "reset_known", "due_now", "standby_quota"):
        bucket[key] = int(bucket.get(key) or 0) + int(item.get(key) or 0)
    bucket["auto_recover_enabled"] = bool(bucket.get("auto_recover_enabled")) or bool(item.get("auto_recover_enabled"))
    for key in ("next_reset_at", "next_recovery_at"):
        current = int(bucket.get(key) or 0)
        incoming = int(item.get(key) or 0)
        if incoming > 0 and (current <= 0 or incoming < current):
            bucket[key] = incoming


def _collect_quota_stats(panel_states, now_ts=None):
    now_ts = float(now_ts or time.time())
    global_bucket = _empty_quota_bucket()
    panels = {}
    for panel_id, panel_name, stats in panel_states:
        bucket = _empty_quota_bucket(panel_id, panel_name)
        _merge_quota_bucket(bucket, stats or {})
        panels[str(panel_id or "")] = bucket
        _merge_quota_bucket(global_bucket, bucket)
    return {"updated_at": int(now_ts), "global": global_bucket, "panels": panels}


EMAIL_RE = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I)


def _email_from_text(value):
    text = str(value or "").strip()
    if not text:
        return ""
    text = re.sub(r"^codex[_-]", "", text, flags=re.I)
    text = re.sub(r"\.json$", "", text, flags=re.I)
    match = EMAIL_RE.search(text)
    if not match:
        return ""
    return match.group(0).rstrip('.,;:)"\']>').lower()


def _email_from_db_row(row):
    row = row or {}
    for value in (row.get("account"), row.get("email"), row.get("name")):
        email = _email_from_text(value)
        if email:
            return email
    return ""


def _email_domain(email):
    text = str(email or "").strip().lower()
    at = text.rfind("@")
    if at < 0:
        return "未知"
    domain = text[at + 1 :].strip(".")
    return domain or "未知"


def _empty_email_stats_bucket(panel_id="", panel_name=""):
    return {
        "panel_id": str(panel_id or ""),
        "panel_name": str(panel_name or ""),
        "total": 0,
        "domain_count": 0,
        "invalid_count": 0,
        "reset_unknown": 0,
        "discovery_injected": 0,
        "domains": [],
        "invalid": [],
    }


def _email_status_key_from_db_row(row):
    if bool((row or {}).get("invalid_401")):
        return "invalid_401"
    if bool((row or {}).get("quota_exhausted")):
        return "invalid_quota"
    if bool((row or {}).get("standby")):
        return "standby"
    if not bool((row or {}).get("enabled")):
        return "closed"
    raw = str((row or {}).get("status_key") or "").strip()
    if raw in {"active", "unknown"}:
        return raw
    return "active"


def _build_email_stats_from_panel_rows(panel_rows_by_id, panel_names=None, now_ts=None):
    panel_names = panel_names or {}
    now_ts = int(now_ts or _now_ts())
    global_domains = {}
    global_invalid = []
    global_total = 0
    global_reset_unknown = 0
    panels = {}

    def add_domain(domain_map, domain, status_key, reset_unknown, discovery_injected, email):
        item = domain_map.setdefault(
            domain,
            {
                "domain": domain,
                "total": 0,
                "active": 0,
                "standby": 0,
                "closed": 0,
                "invalid_401": 0,
                "invalid_quota": 0,
                "unknown": 0,
                "reset_unknown": 0,
                "discovery_injected": 0,
                "samples": [],
            },
        )
        item["total"] += 1
        if status_key in item:
            item[status_key] += 1
        else:
            item["unknown"] += 1
        if reset_unknown:
            item["reset_unknown"] += 1
        if discovery_injected:
            item["discovery_injected"] += 1
        if email and len(item["samples"]) < 3 and email not in item["samples"]:
            item["samples"].append(email)

    def finalize(bucket, domain_map, invalid_items, total, reset_unknown, discovery_injected):
        domains = sorted(
            domain_map.values(),
            key=lambda x: (-int(x.get("total") or 0), str(x.get("domain") or "")),
        )
        invalid_sorted = sorted(
            invalid_items,
            key=lambda x: (str(x.get("domain") or ""), str(x.get("email") or ""), str(x.get("name") or "")),
        )
        bucket["total"] = int(total or 0)
        bucket["reset_unknown"] = int(reset_unknown or 0)
        bucket["discovery_injected"] = int(discovery_injected or 0)
        bucket["domain_count"] = len(domains)
        bucket["invalid_count"] = len(invalid_sorted)
        bucket["domains"] = domains
        bucket["invalid"] = invalid_sorted[:EMAIL_STATS_MAX_INVALID_ITEMS]
        return bucket

    for panel_id, rows in (panel_rows_by_id or {}).items():
        panel_id = str(panel_id or "").strip()
        panel_name = str(panel_names.get(panel_id) or panel_id).strip()
        domain_map = {}
        invalid_items = []
        panel_total = 0
        panel_reset_unknown = 0
        panel_discovery_injected = 0
        for row in rows or []:
            if not bool((row or {}).get("present_remote")):
                continue
            panel_total += 1
            global_total += 1
            email = _email_from_db_row(row)
            domain = _email_domain(email)
            status_key = _email_status_key_from_db_row(row)
            group = str((row or {}).get("priority_group") or "").strip()
            desired = (row or {}).get("priority_desired")
            discovery_injected = bool(_priority_injected_bucket_from_value(group, desired))
            reset_unknown = group == "reset_at_missing" and not discovery_injected and not bool((row or {}).get("invalid_401"))
            if reset_unknown:
                panel_reset_unknown += 1
                global_reset_unknown += 1
            if discovery_injected:
                panel_discovery_injected += 1
            add_domain(domain_map, domain, status_key, reset_unknown, discovery_injected, email)
            add_domain(global_domains, domain, status_key, reset_unknown, discovery_injected, email)
            if status_key == "invalid_401":
                invalid_item = {
                    "email": email or str((row or {}).get("account") or (row or {}).get("name") or "-"),
                    "domain": domain,
                    "panel_id": panel_id,
                    "panel_name": panel_name,
                    "name": str((row or {}).get("name") or ""),
                    "reason": str((row or {}).get("invalid_401_label") or (row or {}).get("disabled_reason_label") or "401"),
                    "message": str((row or {}).get("check_error") or "")[:240],
                }
                invalid_items.append(invalid_item)
                global_invalid.append(dict(invalid_item))
        panels[panel_id] = finalize(_empty_email_stats_bucket(panel_id, panel_name), domain_map, invalid_items, panel_total, panel_reset_unknown, panel_discovery_injected)

    global_discovery_injected = sum(int((item or {}).get("discovery_injected") or 0) for item in global_domains.values())
    global_bucket = finalize(_empty_email_stats_bucket("", "全部面板"), global_domains, global_invalid, global_total, global_reset_unknown, global_discovery_injected)
    payload = {
        "version": EMAIL_STATS_SCHEMA_VERSION,
        "updated_at": now_ts,
        "refresh_interval_seconds": EMAIL_STATS_REFRESH_INTERVAL_SECONDS,
        "next_refresh_at": now_ts + EMAIL_STATS_REFRESH_INTERVAL_SECONDS,
        "source": "credential_state_db",
        "global": global_bucket,
        "panels": panels,
    }
    return payload


def _read_email_stats_cache(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_email_stats_cache(path, payload):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


class PanelState:
    def __init__(self, ns, conf, config_path):
        self.ns = ns
        self.conf = dict(conf or {})
        self.config_path = config_path
        self.lock = threading.RLock()
        self.rows = []
        self.standby = set()
        self.auto_running = False
        self.auto_stop = threading.Event()
        self.auto_status = "未启动"
        self.auto_last = {}
        self.action_progress = self._empty_progress()
        self.delete_history_path = _delete_history_path(config_path)
        self.review_401_path = _review_401_path(config_path)
        self.disabled_reason_path = _disabled_reason_path(config_path)
        self.quota_check_runtime_path = _quota_check_runtime_path(config_path)
        self.credential_db = CredentialDB(credential_db_path(config_path))
        self._quota_recovery_retry_after = {}
        self._risk_guard_circuit_until = 0
        self._risk_guard_degraded_until = 0
        self._risk_guard_last_reason = ""
        _ensure_delete_history_file(self.delete_history_path)
        _ensure_review_401_file(self.review_401_path)
        _ensure_disabled_reason_file(self.disabled_reason_path)
        _ensure_quota_check_runtime_file(self.quota_check_runtime_path)
        self._load_standby()

    def close(self):
        try:
            self.credential_db.close()
        except Exception:
            pass

    @staticmethod
    def _empty_progress():
        return {
            "op": "", "op_label": "", "running": False,
            "total": 0, "done": 0, "success": 0, "failed": 0,
            "last_name": "", "last_error": "", "message": "",
            "started_at": 0.0, "updated_at": 0.0, "ended_at": 0.0,
            "eta_seconds": -1,
            "phase": "", "phase_index": 0, "phase_total": 0,
            "extra": {},
        }

    # ── logging helpers ──────────────────────────────────────────

    def _log(self, message):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        print(f"[cliproxy-web {ts}] {message}", flush=True)

    def _names_preview(self, names, limit=10):
        arr = [str(x or "").strip() for x in (names or []) if str(x or "").strip()]
        if len(arr) <= limit:
            return ",".join(arr)
        return ",".join(arr[:limit]) + f"...(+{len(arr) - limit})"

    def _status_summary_text(self):
        with self.lock:
            total = len(self.rows)
            active = len([x for x in self.rows if self._bucket(x) == "active"])
            closed = len([x for x in self.rows if self._bucket(x) == "closed"])
            standby_c = len([x for x in self.rows if self._bucket(x) == "standby"])
            inv401 = len([x for x in self.rows if self._bucket(x) == "invalid_401"])
            invq = len([x for x in self.rows if self._bucket(x) == "invalid_quota"])
        return f"total={total} active={active} closed={closed} standby={standby_c} invalid401={inv401} invalid_quota={invq}"

    def _panel_meta(self):
        panel_id = str(self.conf.get("id") or "").strip()
        panel_name = str(self.conf.get("name") or self.conf.get("panel_name") or panel_id or "默认面板").strip()
        return panel_id, panel_name or "默认面板"

    def _row_priority_value(self, row):
        if not isinstance(row, dict):
            return None
        for value in (row.get("priority"), (row.get("raw") or {}).get("priority")):
            if value is None or value == "":
                continue
            try:
                return int(value)
            except Exception:
                continue
        return None

    def _db_record_from_row(self, row, now_ts=None, last_401_check_at=None, last_quota_check_at=None):
        now_ts = int(now_ts or _now_ts())
        bucket = self._bucket(row)
        usage_text = self._usage(row)
        panel_id, panel_name = self._panel_meta()
        return {
            "panel_id": panel_id,
            "panel_name": panel_name,
            "name": str(row.get("name") or "").strip(),
            "account": str(row.get("account") or "").strip(),
            "auth_index": str(row.get("auth_index") or "").strip(),
            "provider": str(row.get("provider") or "").strip(),
            "credential_type": str(row.get("type") or "").strip(),
            "present_remote": True,
            "enabled": not bool(row.get("disabled")),
            "standby": bool(row.get("standby")),
            "status_key": bucket,
            "status_text": self._status_text(row, bucket),
            "usage_text": usage_text,
            "invalid_401": bool(row.get("invalid_401")),
            "invalid_401_kind": str(row.get("invalid_401_kind") or "").strip(),
            "invalid_401_label": str(row.get("invalid_401_label") or "").strip(),
            "quota_exhausted": bool(row.get("invalid_quota")) and not bool(row.get("invalid_401")),
            "usage_missing": bool(row.get("disabled")) and not bool(row.get("invalid_401")) and not bool(row.get("invalid_quota")) and not bool(str(usage_text or "").strip()),
            "used_percent": row.get("used_percent"),
            "primary_used_percent": row.get("primary_used_percent"),
            "individual_used_percent": row.get("individual_used_percent"),
            "primary_reset_at": row.get("primary_reset_at"),
            "individual_reset_at": row.get("individual_reset_at"),
            "quota_source": str(row.get("quota_source") or "").strip(),
            "reset_at": row.get("reset_at") or 0,
            "check_error": str(row.get("check_error") or "").strip(),
            "disabled_reason_source": str(row.get("disabled_reason_source") or "").strip(),
            "disabled_reason_kind": str(row.get("disabled_reason_kind") or "").strip(),
            "disabled_reason_label": str(row.get("disabled_reason_label") or "").strip(),
            "disabled_reason_detail": str(row.get("disabled_reason_detail") or "").strip(),
            "disabled_at": _i(row.get("disabled_at"), 0, 0, 10 ** 10),
            "priority_current": self._row_priority_value(row),
            "last_state_sync_at": now_ts,
            "last_401_check_at": int(last_401_check_at) if last_401_check_at is not None else None,
            "last_quota_check_at": int(last_quota_check_at) if last_quota_check_at is not None else None,
            "updated_at": now_ts,
        }

    def _db_sync_rows(self, names=None, mark_missing=False, last_401_check_at=None, last_quota_check_at=None):
        try:
            selected = set(_names(names))
            now_ts = _now_ts()
            with self.lock:
                records = []
                seen_names = []
                for row in self.rows:
                    name = str(row.get("name") or "").strip()
                    if not name:
                        continue
                    if selected and name not in selected:
                        continue
                    records.append(
                        self._db_record_from_row(
                            row,
                            now_ts=now_ts,
                            last_401_check_at=last_401_check_at,
                            last_quota_check_at=last_quota_check_at,
                        )
                    )
                    seen_names.append(name)
                panel_id, _ = self._panel_meta()
            self.credential_db.upsert_records(
                records,
                panel_id=panel_id if mark_missing else "",
                seen_names=seen_names if mark_missing else None,
                synced_at=now_ts,
            )
        except Exception as exc:
            self._log(f"状态库同步失败: panel={self._panel_meta()[0]} err={exc}")

    def _db_append_events(self, events):
        try:
            self.credential_db.append_events(events)
        except Exception as exc:
            self._log(f"状态库事件写入失败: panel={self._panel_meta()[0]} err={exc}")

    def _db_mark_remote_missing_names(self, names, status_key="missing_remote", status_text="missing_remote"):
        selected = _names(names)
        if not selected:
            return
        try:
            self.credential_db.mark_remote_missing(
                self._panel_meta()[0],
                selected,
                status_key=status_key,
                status_text=status_text,
                updated_at=_now_ts(),
            )
        except Exception as exc:
            self._log(f"状态库远端缺失标记失败: panel={self._panel_meta()[0]} err={exc}")

    def credential_db_summary(self):
        panel_id, _ = self._panel_meta()
        return self.credential_db.summary(panel_id)

    def _latest_priority_manifest_path(self):
        candidates = []
        for base in ("/data/priority-sync-ssh-backups", "/data/priority-sync-backups", self._out_path("priority-sync-ssh-backups"), self._out_path("priority-sync-backups")):
            path = self.ns["Path"](base)
            if not path.exists() or not path.is_dir():
                continue
            for child in path.iterdir():
                manifest = child / "manifest.json"
                if manifest.exists():
                    candidates.append(manifest)
        if not candidates:
            return None
        return max(candidates, key=lambda item: item.stat().st_mtime)

    def _priority_group_from_manifest_entry(self, entry):
        group = str(entry.get("priority_group") or "").strip()
        if group:
            return group
        classification = str(entry.get("classification") or "").strip().lower()
        if classification == "quota_exhausted":
            return "quota_exhausted"
        if classification == "invalid_401":
            return "invalid_401"
        desired_priority = _i(entry.get("desired_priority"), 0, 0, 10 ** 10)
        if desired_priority == PRIORITY_QUOTA:
            return "quota_exhausted"
        if desired_priority == PRIORITY_RESET_MISSING:
            return "reset_at_missing"
        return _priority_group_from_value(desired_priority)

    def _manifest_priority_entries(self, payload, panel_id):
        entries = []
        seen = set()
        for server_data in (payload.get("servers") or {}).values():
            for raw_entry in server_data.get("entries") or []:
                entry_panel_id = str(raw_entry.get("panel_id") or "").strip()
                name = str(raw_entry.get("name") or "").strip()
                if entry_panel_id != panel_id or not name:
                    continue
                key = (entry_panel_id, name)
                if key in seen:
                    continue
                seen.add(key)
                entry = dict(raw_entry)
                entry["priority_group"] = self._priority_group_from_manifest_entry(entry)
                entries.append(entry)
        for manifest_panel_id, panel_data in (payload.get("panels") or {}).items():
            entry_panel_id = str(panel_data.get("panel_id") or manifest_panel_id or "").strip()
            if entry_panel_id != panel_id:
                continue
            for raw_entry in panel_data.get("entries") or []:
                name = str(raw_entry.get("name") or "").strip()
                if not name:
                    continue
                key = (entry_panel_id, name)
                if key in seen:
                    continue
                seen.add(key)
                entry = dict(raw_entry)
                entry["panel_id"] = entry_panel_id
                entry["priority_group"] = self._priority_group_from_manifest_entry(entry)
                entries.append(entry)
        return entries

    def _seed_priority_state_from_manifest(self):
        panel_id, _ = self._panel_meta()
        counts = self.credential_db.priority_group_counts(panel_id)
        if counts.get("tracked") and any(_i(counts.get(bucket), 0, 0, 10 ** 9) for bucket in PRIORITY_DAY_BUCKETS):
            return
        manifest_path = self._latest_priority_manifest_path()
        if manifest_path is None:
            return
        try:
            payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            return
        created_at = _i(payload.get("created_at"), _now_ts(), 0, 10 ** 10)
        row_map = {}
        with self.lock:
            for row in self.rows:
                name = str(row.get("name") or "").strip()
                if name:
                    row_map[name] = dict(row)
        state_records = []
        priority_records = []
        for entry in self._manifest_priority_entries(payload, panel_id):
            name = str(entry.get("name") or "").strip()
            if not name:
                continue
            priority_group = self._priority_group_from_manifest_entry(entry)
            desired_priority = entry.get("desired_priority")
            if desired_priority is None and priority_group:
                desired_priority = _priority_value_for_group(priority_group)
            row = row_map.get(name)
            if row is not None:
                state_record = self._db_record_from_row(row, now_ts=created_at)
                if priority_group == "quota_exhausted":
                    state_record["quota_exhausted"] = True
                    state_record["last_quota_check_at"] = created_at
                elif priority_group == "invalid_401":
                    state_record["invalid_401"] = True
                    state_record["last_401_check_at"] = created_at
                state_records.append(state_record)
            priority_records.append(
                {
                    "panel_id": panel_id,
                    "panel_name": str((row or {}).get("panel_name") or self.conf.get("name") or panel_id).strip(),
                    "name": name,
                    # Manifest is planning data, not remote truth.
                    "priority_current": None,
                    "priority_desired": desired_priority,
                    "priority_group": priority_group,
                    "last_priority_applied_at": 0,
                    "discovery_injected_at": (
                        _i(entry.get("discovery_injected_at"), created_at, 0, 10 ** 10)
                        if _priority_injected_bucket_from_value(priority_group, desired_priority)
                        else 0
                    ),
                    "discovery_cooldown_days": (
                        _i(entry.get("discovery_cooldown_days"), 0, 0, 365)
                        if _priority_injected_bucket_from_value(priority_group, desired_priority)
                        else 0
                    ),
                }
            )
        if state_records:
            self.credential_db.upsert_records(state_records, synced_at=created_at)
        if priority_records:
            self.credential_db.update_priority_records(priority_records)

    def sync_priority_state(self, names=None):
        self._seed_priority_state_from_manifest()
        panel_id, panel_name = self._panel_meta()
        db_map = self.credential_db.state_map(panel_id, names)
        selected = set(_names(names))
        now_ts = _now_ts()
        bias_map = _priority_bias_map(self.conf.get("priority_biases"))
        priority_reset_window_minutes = _normalize_priority_reset_window_minutes(self.conf.get("priority_reset_window_minutes"))
        records = []
        with self.lock:
            for row in self.rows:
                name = str(row.get("name") or "").strip()
                if not name:
                    continue
                if selected and name not in selected:
                    continue
                account = str(row.get("account") or "").strip()
                db_row = db_map.get(name) or {}
                existing_group = str(db_row.get("priority_group") or "").strip()
                existing_desired = db_row.get("priority_desired")
                previous_discovery_bucket = _priority_injected_bucket_from_value(existing_group, existing_desired)
                primary_reset_at = _i(row.get("primary_reset_at"), 0, 0, 10 ** 10)
                if primary_reset_at <= 0:
                    primary_reset_at = _i(db_row.get("primary_reset_at"), 0, 0, 10 ** 10)
                individual_reset_at = _i(row.get("individual_reset_at"), 0, 0, 10 ** 10)
                if individual_reset_at <= 0:
                    individual_reset_at = _i(db_row.get("individual_reset_at"), 0, 0, 10 ** 10)
                tier = _credential_membership_tier(
                    name,
                    account,
                    row.get("usage"),
                    row.get("status"),
                )
                reset_at = _i(row.get("reset_at"), 0, 0, 10 ** 10)
                if reset_at <= 0:
                    reset_at = _priority_reset_from_usage(self._usage(row))
                if reset_at <= 0:
                    reset_at = _i(db_row.get("reset_at"), 0, 0, 10 ** 10)
                if tier == "team":
                    team_resets = [ts for ts in (primary_reset_at, individual_reset_at, reset_at) if _i(ts, 0, 0, 10 ** 10) > 0]
                    if team_resets:
                        reset_at = min(team_resets)
                quota_exhausted = bool(row.get("invalid_quota")) or bool(db_row.get("quota_exhausted"))
                priority_group = "reset_at_missing"
                if row.get("invalid_401"):
                    priority_group = "invalid_401"
                    quota_exhausted = False
                elif quota_exhausted:
                    priority_group = "quota_exhausted"
                elif reset_at > 0:
                    priority_group = _priority_group_from_reset_at(reset_at, now_ts=now_ts)
                elif existing_group in PRIORITY_DAY_BUCKETS:
                    priority_group = existing_group
                priority_bias = _priority_bias_for_name_account(
                    bias_map,
                    name=name,
                    account=account,
                )
                row_priority = self._row_priority_value(row)
                db_priority = db_row.get("priority_current")
                prefer_db_priority = (
                    db_priority is not None
                    and _i(db_row.get("last_priority_applied_at"), 0, 0, 10 ** 10)
                    > _i(db_row.get("last_state_sync_at"), 0, 0, 10 ** 10)
                )
                priority_desired = _priority_value_for_group(
                    priority_group,
                    reset_at=reset_at,
                    bias=priority_bias,
                    window_minutes=priority_reset_window_minutes,
                )
                if selected and priority_group == "reset_at_missing":
                    if previous_discovery_bucket:
                        priority_desired = existing_desired
                records.append(
                    {
                        "panel_id": panel_id,
                        "panel_name": panel_name,
                        "name": name,
                        "account": account,
                        "priority_current": (
                            db_priority
                            if prefer_db_priority
                            else (row_priority if row_priority is not None else db_priority)
                        ),
                        "priority_desired": priority_desired,
                        "priority_group": priority_group,
                        "reset_at": reset_at,
                        "primary_reset_at": primary_reset_at,
                        "individual_reset_at": individual_reset_at,
                        "priority_bias": priority_bias,
                        "last_priority_applied_at": db_row.get("last_priority_applied_at"),
                        "first_seen_at": db_row.get("first_seen_at"),
                        "last_seen_at": db_row.get("last_seen_at"),
                        "updated_at": db_row.get("updated_at") or db_row.get("last_state_sync_at"),
                        "previous_discovery_bucket": previous_discovery_bucket,
                        "discovery_injected_at": (
                            _i(db_row.get("discovery_injected_at"), 0, 0, 10 ** 10)
                            if priority_group == "reset_at_missing" and previous_discovery_bucket
                            else 0
                        ),
                        "discovery_cooldown_days": (
                            _i(db_row.get("discovery_cooldown_days"), 0, 0, 365)
                            if priority_group == "reset_at_missing" and previous_discovery_bucket
                            else 0
                        ),
                        "discovery_injection_eligible": (
                            priority_group == "reset_at_missing"
                            and not bool(row.get("disabled"))
                            and not bool(row.get("standby"))
                            and not bool(row.get("invalid_401"))
                            and not bool(quota_exhausted)
                        ),
                    }
                )
        if not selected:
            rotation_cfg = _priority_adaptive_rotation_config(self.conf)
            _apply_priority_adaptive_rotation(records, self.conf)
            if not rotation_cfg["enabled"]:
                _apply_priority_discovery_injection(records, self.conf, panel_id)
        if records:
            self.credential_db.update_priority_records(records)

    def _priority_row_info_map(self):
        panel_id, _ = self._panel_meta()
        db_map = self.credential_db.state_map(panel_id)
        out = {}
        for name, item in db_map.items():
            raw_group = str(item.get("priority_group") or "").strip()
            desired = item.get("priority_desired")
            injected_bucket = _priority_injected_bucket_from_value(raw_group, desired)
            effective_group = injected_bucket or raw_group
            cooldown_item = {**item, "previous_discovery_bucket": injected_bucket}
            discovery_injected_at = _priority_discovery_cooldown_anchor(cooldown_item) if injected_bucket else 0
            discovery_cooldown_days = _priority_discovery_cooldown_days(
                {**cooldown_item, "discovery_injected_at": discovery_injected_at},
                self.conf,
            ) if injected_bucket else 0
            out[name] = {
                "priority_group": effective_group,
                "priority_raw_group": raw_group,
                "priority_label": _priority_effective_label(raw_group, desired),
                "priority_desired": _i(item.get("priority_desired"), 0, 0, 10 ** 10),
                "priority_current": item.get("priority_current"),
                "quota_exhausted_tracked": bool(item.get("quota_exhausted")),
                "db_reset_at": _i(item.get("reset_at"), 0, 0, 10 ** 10),
                "reset_at_missing_injected": bool(injected_bucket),
                "discovery_bucket": injected_bucket,
                "discovery_injected_at": discovery_injected_at,
                "discovery_cooldown_days": int(discovery_cooldown_days),
                "discovery_cooldown_bucket": injected_bucket if discovery_cooldown_days > 0 else "",
                "discovery_cooldown_applied": bool(discovery_cooldown_days > 0),
                "last_priority_applied_at": _i(item.get("last_priority_applied_at"), 0, 0, 10 ** 10),
            }
        return out

    def _download_auth_file_text(self, base_url, token, name, timeout):
        requests = self.ns["requests"]
        resp = requests.get(
            f"{base_url}/v0/management/auth-files/download",
            params={"name": name},
            headers=self.ns["mgmt_headers"](token),
            timeout=timeout,
        )
        resp.raise_for_status()
        return resp.text

    def _upload_auth_file_text(self, base_url, token, name, raw_text, timeout):
        requests = self.ns["requests"]
        resp = requests.post(
            f"{base_url}/v0/management/auth-files?name={quote(str(name), safe='')}",
            data=raw_text.encode("utf-8"),
            headers={**self.ns["mgmt_headers"](token), "Content-Type": "application/json"},
            timeout=timeout,
        )
        resp.raise_for_status()
        data = self.ns["safe_json"](resp)
        if data.get("status") != "ok":
            raise RuntimeError(f"上传凭证失败: name={name} resp={data}")

    def _review_401_entries_for_panel(self):
        panel_id, _ = self._panel_meta()
        with REVIEW_401_LOCK:
            payload = _read_review_401_unlocked(self.review_401_path)
        return [
            dict(item)
            for item in (payload.get("entries") or [])
            if str(item.get("panel_id") or "").strip() == panel_id and str(item.get("name") or "").strip()
        ]

    def _rescue_archive_dir(self, now_ts=None):
        panel_id, panel_name = self._panel_meta()
        stamp = datetime.fromtimestamp(int(now_ts or time.time())).strftime("%Y%m%d-%H%M%S")
        panel_slug = _panel_slug(panel_name or panel_id) or _panel_slug(panel_id) or "panel"
        path_cls = self.ns["Path"]
        base = path_cls("/data") if os.path.isdir("/data") and os.access("/data", os.W_OK) else self._out_path("data")
        path = base / "401-rescue-archive" / stamp / f"{panel_id}-{panel_slug}"
        path.mkdir(parents=True, exist_ok=True)
        (path / "auth-files").mkdir(parents=True, exist_ok=True)
        return path

    def _backup_auth_files_for_rescue(self, names, rt, archive_dir):
        selected = _names(names)
        if not selected:
            return {"ok_names": [], "failed_names": [], "results": []}
        import concurrent.futures
        files_dir = archive_dir / "auth-files"
        files_dir.mkdir(parents=True, exist_ok=True)

        def one(name):
            try:
                text = self._download_auth_file_text(rt["base"], rt["token"], name, rt["timeout"])
                target = files_dir / _safe_archive_filename(name)
                with open(target, "w", encoding="utf-8") as f:
                    f.write(text)
                return {"name": name, "ok": True, "path": str(target.relative_to(archive_dir)), "bytes": len(text.encode("utf-8"))}
            except Exception as exc:
                return {"name": name, "ok": False, "error": str(exc)}

        workers = max(1, min(32, int(rt.get("delete_workers") or 8), len(selected)))
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [pool.submit(one, name) for name in selected]
            for fut in concurrent.futures.as_completed(futures):
                results.append(fut.result())
        ok_names = sorted({item.get("name") for item in results if item.get("ok") and item.get("name")})
        failed_names = sorted(set(selected) - set(ok_names))
        return {"ok_names": ok_names, "failed_names": failed_names, "results": results}

    def _delete_archived_401_names(self, names, rt, archive_dir):
        selected = _names(names)
        if not selected:
            return {"deleted_names": [], "failed_names": [], "results": []}
        ret = asyncio.run(self.ns["delete_names"](rt["base"], rt["token"], selected, rt["delete_workers"], rt["timeout"]))
        deleted = sorted({item.get("name") for item in ret if item.get("deleted") and item.get("name")})
        failed = sorted(set(selected) - set(deleted))
        deleted_set = set(deleted)
        with self.lock:
            self._refresh_standby_from_rows_locked()
            self.rows = [x for x in self.rows if x.get("name") not in deleted_set]
            self.standby = {x for x in self.standby if x not in deleted_set}
            self._clear_quota_recovery_retry_locked(deleted_set)
            self._cleanup_quota_recovery_retry_locked()
        self._save_standby()
        if deleted:
            self._clear_disabled_reason_entries(deleted)
            self._clear_review_401_entries(deleted)
            self._db_mark_remote_missing_names(deleted, status_key="archived_401", status_text="archived_401")
            self._record_delete_event("auto_401_rescue_archive", len(deleted))
            now_ts = _now_ts()
            self._db_append_events([
                {
                    "panel_id": self._panel_meta()[0],
                    "name": name,
                    "event_type": "invalid_401_archived",
                    "event_source": "auto_401_rescue_archive",
                    "status_key": "archived_401",
                    "payload": {"archive_dir": str(archive_dir)},
                    "created_at": now_ts,
                }
                for name in deleted
            ])
        return {"deleted_names": deleted, "failed_names": failed, "results": ret}

    def rescue_401_plan(self, now_ts=None):
        now_ts = int(now_ts or time.time())
        entries = self._review_401_entries_for_panel()
        due_names = []
        next_ts = 0
        overdue_7d = 0
        for item in entries:
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            next_retry_at = _i(item.get("next_retry_at"), 0, 0, 10 ** 10)
            if next_retry_at <= 0 or next_retry_at <= now_ts:
                due_names.append(name)
            elif next_ts <= 0 or next_retry_at < next_ts:
                next_ts = next_retry_at
            first_seen = _i(item.get("first_seen_at"), 0, 0, 10 ** 10)
            if REVIEW_401_RESCUE_ARCHIVE_ENABLED and first_seen > 0 and now_ts - first_seen >= REVIEW_401_RESCUE_MAX_AGE_SECONDS:
                overdue_7d += 1
        return {
            "enabled": True,
            "total": len(entries),
            "due_count": len(due_names),
            "due_names": due_names,
            "overdue_7d": overdue_7d,
            "next_ts": int(now_ts if due_names else next_ts or 0),
        }

    def rescue_401_queue(self, now_ts=None, force=False, limit=None, track_progress=True):
        now_ts = int(now_ts or time.time())
        panel_id, panel_name = self._panel_meta()
        entries = self._review_401_entries_for_panel()
        if not entries:
            return {
                "enabled": True,
                "candidates": 0,
                "checked": 0,
                "recovered": 0,
                "archived": 0,
                "retry_later": 0,
                "ambiguous": 0,
                "missing_remote": 0,
                "backup_failed": 0,
                "delete_failed": 0,
                "archive_dir": "",
            }
        due = []
        for item in entries:
            next_retry_at = _i(item.get("next_retry_at"), 0, 0, 10 ** 10)
            if force or next_retry_at <= 0 or next_retry_at <= now_ts:
                due.append(item)
        if limit not in (None, "", 0):
            due = due[:max(1, int(limit))]
        if not due:
            next_retry = min((_i(item.get("next_retry_at"), 0, 0, 10 ** 10) for item in entries if _i(item.get("next_retry_at"), 0, 0, 10 ** 10) > 0), default=0)
            return {
                "enabled": True,
                "candidates": 0,
                "checked": 0,
                "recovered": 0,
                "archived": 0,
                "retry_later": len(entries),
                "ambiguous": 0,
                "missing_remote": 0,
                "backup_failed": 0,
                "delete_failed": 0,
                "archive_dir": "",
                "next_retry_at": next_retry,
            }

        rt = self._runtime(True)
        with self.lock:
            rows_loaded = bool(self.rows)
        if not rows_loaded:
            try:
                self.refresh()
            except Exception as refresh_exc:
                self._log(f"401救援前刷新列表失败，将继续按远端 auth-files 复查: {refresh_exc}")
        selected_names = [str(item.get("name") or "").strip() for item in due if str(item.get("name") or "").strip()]
        if track_progress:
            self._progress_start("rescue_401", len(selected_names) or 1, label="401救援", extra={"recovered": 0, "archived": 0, **self._live_counts()})
            self._progress_update_message(f"正在复查 {len(selected_names)} 个401救援账号...")

        files = self.ns["fetch_auth_files"](rt["base"], rt["token"], rt["timeout"])
        by_name = {str(item.get("name") or "").strip(): item for item in files if str(item.get("name") or "").strip()}
        missing_remote = sorted(set(selected_names) - set(by_name))
        if missing_remote:
            with self.lock:
                missing_set = set(missing_remote)
                self.rows = [row for row in self.rows if str(row.get("name") or "").strip() not in missing_set]
            self._clear_disabled_reason_entries(missing_remote)
            self._clear_review_401_entries(missing_remote)
            self._db_mark_remote_missing_names(missing_remote, status_key="missing_remote", status_text="missing_remote")

        candidates = [by_name[name] for name in selected_names if name in by_name]
        if not candidates:
            if track_progress:
                self._progress_finish(f"401救援完成: 远端已不存在 {len(missing_remote)} 个")
            return {
                "enabled": True,
                "candidates": len(selected_names),
                "checked": 0,
                "recovered": 0,
                "archived": 0,
                "retry_later": 0,
                "ambiguous": 0,
                "missing_remote": len(missing_remote),
                "backup_failed": 0,
                "delete_failed": 0,
                "archive_dir": "",
            }

        probe = asyncio.run(self._probe_with_progress(
            rt["base"], rt["token"], candidates, rt["ua"], rt["chat_id"],
            rt["workers"], rt["timeout"], rt["retries"],
            track=False,
            # 401 救援也先走 CPA 管理刷新路径，再 api-call 探测；
            # 这样可触发 CPA 自身重新获取 access token 的逻辑。
            refresh_candidates=True,
            risk_source="rescue_401",
            risk_protective=True,
        ))
        self._apply_probe(probe)
        by_entry = {str(item.get("name") or "").strip(): item for item in due}
        recovered_candidates = sorted({
            item.get("name")
            for item in probe
            if item.get("name") and item.get("status_code") == 200 and not item.get("invalid_401") and not item.get("error")
        })
        invalid_names = sorted({item.get("name") for item in probe if item.get("name") and item.get("invalid_401")})
        known = set(recovered_candidates) | set(invalid_names)
        ambiguous_names = sorted({item.get("name") for item in probe if item.get("name") and item.get("name") not in known})

        enabled = []
        enable_failed = []
        if recovered_candidates:
            if track_progress:
                self._progress_update_message(f"正在恢复 {len(recovered_candidates)} 个可用账号...")
            recover_result = self.recover(recovered_candidates, drop_standby=True, clear_review_401=False)
            enabled = sorted(recover_result.get("ok_names") or [])
            enable_failed = sorted(set(recovered_candidates) - set(enabled))
            if enabled:
                self._db_append_events([
                    {
                        "panel_id": panel_id,
                        "name": name,
                        "event_type": "invalid_401_recovered",
                        "event_source": "auto_401_rescue",
                        "status_key": "active",
                        "payload": {},
                        "created_at": now_ts,
                    }
                    for name in enabled
                ])

        archive_due = []
        retry_updates = {}
        retry_base = now_ts + REVIEW_401_RESCUE_INTERVAL_SECONDS

        def fail_patch(name, status, message="", probe_item=None, count_failure=True):
            entry = by_entry.get(name) or {}
            attempts = _i(entry.get("recovery_attempts"), 0, 0, 10 ** 9) + 1
            fails = _i(entry.get("consecutive_fail_days"), 0, 0, 3650) + (1 if count_failure else 0)
            patch = {
                "recovery_attempts": attempts,
                "last_recovery_at": now_ts,
                "consecutive_fail_days": fails,
                "next_retry_at": retry_base,
                "last_recovery_status": status,
                "last_recovery_message": str(message or "").strip()[:500],
                "last_seen_at": now_ts,
            }
            if probe_item:
                reason_kind = _normalize_401_reason_kind(probe_item.get("invalid_401_kind"))
                patch.update({
                    "last_status_code": _i(probe_item.get("status_code"), 0, 0, 999),
                    "reason_kind": reason_kind,
                    "reason_label": str(probe_item.get("invalid_401_label") or REVIEW_401_REASON_LABELS.get(reason_kind, "未分类")).strip(),
                    "reason_code": str(probe_item.get("invalid_401_code") or "").strip(),
                    "reason_message": str(probe_item.get("invalid_401_message") or "").strip(),
                    "disabled": False,
                })
            return patch

        probe_by_name = {str(item.get("name") or "").strip(): item for item in probe if str(item.get("name") or "").strip()}
        for name in invalid_names:
            entry = by_entry.get(name) or {}
            first_seen = _i(entry.get("first_seen_at"), now_ts, 0, 10 ** 10) or now_ts
            if REVIEW_401_RESCUE_ARCHIVE_ENABLED and now_ts - first_seen >= REVIEW_401_RESCUE_MAX_AGE_SECONDS:
                archive_due.append(name)
            else:
                p = probe_by_name.get(name) or {}
                retry_updates[name] = fail_patch(name, "still_401", p.get("invalid_401_message") or p.get("invalid_401_code") or "仍然401", p, count_failure=True)
        for name in ambiguous_names + enable_failed:
            p = probe_by_name.get(name) or {}
            retry_updates[name] = fail_patch(name, "deferred", p.get("error") or "本次复查结果不明确，暂不归档", p, count_failure=False)

        archive_dir = None
        backup_failed = []
        delete_failed = []
        archived = []
        backup_results = {"results": []}
        delete_results = {"results": []}
        if archive_due:
            archive_dir = self._rescue_archive_dir(now_ts)
            if track_progress:
                self._progress_update_message(f"正在备份 {len(archive_due)} 个满7天仍401账号...")
            backup_results = self._backup_auth_files_for_rescue(archive_due, rt, archive_dir)
            backup_ok = list(backup_results.get("ok_names") or [])
            backup_failed = list(backup_results.get("failed_names") or [])
            if backup_ok:
                if track_progress:
                    self._progress_update_message(f"正在从池子移出 {len(backup_ok)} 个已备份401账号...")
                delete_results = self._delete_archived_401_names(backup_ok, rt, archive_dir)
                archived = list(delete_results.get("deleted_names") or [])
                delete_failed = list(delete_results.get("failed_names") or [])
            for name in sorted(set(backup_failed) | set(delete_failed)):
                retry_updates[name] = fail_patch(name, "archive_failed", "备份或删除失败，暂不移出池子", probe_by_name.get(name), count_failure=False)

        if retry_updates:
            _update_review_401_rescue_state(self.review_401_path, panel_id, retry_updates)

        manifest_path = ""
        if archive_dir:
            manifest = {
                "created_at": now_ts,
                "panel_id": panel_id,
                "panel_name": panel_name,
                "candidates": len(selected_names),
                "checked": len(probe),
                "recovered": enabled,
                "archive_due": archive_due,
                "archived": archived,
                "backup_failed": backup_failed,
                "delete_failed": delete_failed,
                "missing_remote": missing_remote,
                "ambiguous": ambiguous_names,
                "enable_failed": enable_failed,
                "backup_results": backup_results.get("results") or [],
                "delete_results": delete_results.get("results") or [],
                "probe_results": probe,
            }
            manifest_path = str(archive_dir / "manifest.json")
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(manifest, f, ensure_ascii=False, indent=2)

        summary = {
            "enabled": True,
            "candidates": len(selected_names),
            "checked": len(probe),
            "recovered": len(enabled),
            "archived": len(archived),
            "retry_later": len(retry_updates),
            "ambiguous": len(ambiguous_names),
            "missing_remote": len(missing_remote),
            "backup_failed": len(backup_failed),
            "delete_failed": len(delete_failed),
            "archive_dir": str(archive_dir or ""),
            "manifest": manifest_path,
        }
        if track_progress:
            self._progress_set_extra(recovered=len(enabled), archived=len(archived), **self._live_counts())
            self._progress_finish(f"401救援完成: 复查={len(probe)} 恢复={len(enabled)} 归档={len(archived)} 暂留={len(retry_updates)}")
        self._log(
            f"401救援完成: candidates={len(selected_names)} checked={len(probe)} recovered={len(enabled)} "
            f"archived={len(archived)} retry_later={len(retry_updates)} missing={len(missing_remote)} | {self._status_summary_text()}"
        )
        return summary

    def _apply_priority_to_names(self, names, *, source="priority_sync_inline", bypass_rate_limit=False):
        selected = _names(names)
        if not selected:
            return {"selected": 0, "updated": 0, "failed": 0, "rate_limited": 0, "rate_limited_names": [], "ok_names": [], "errors": []}
        panel_id, panel_name = self._panel_meta()
        state_map = self.credential_db.state_map(panel_id, selected)
        rt = self._runtime(True)
        targets = []
        candidate_rows = {}
        for name in selected:
            db_row = state_map.get(name) or {}
            desired = db_row.get("priority_desired")
            if desired is None:
                continue
            current = db_row.get("priority_current")
            if current is not None and int(current) == int(desired):
                continue
            candidate_rows[name] = db_row
            targets.append((name, int(desired)))
        rate_limited_names = []
        if targets and not bool(bypass_rate_limit):
            limit_cfg = self._priority_write_limit_config()
            per_window = int(limit_cfg.get("per_window") or 0)
            if bool(limit_cfg.get("enabled")) and per_window > 0:
                limited_candidates = [
                    name
                    for name, _desired in targets
                    if not self._priority_write_limit_exempt(candidate_rows.get(name) or {})
                ]
                if limited_candidates:
                    since_ts = _now_ts() - int(limit_cfg.get("window_seconds") or (24 * 60 * 60))
                    apply_counts = self.credential_db.event_counts_since(
                        panel_id,
                        limited_candidates,
                        "priority_applied",
                        since_ts=since_ts,
                    )
                    limited_set = set()
                    for name in limited_candidates:
                        count = int(apply_counts.get(name) or 0)
                        recent_applied_at = _i((candidate_rows.get(name) or {}).get("last_priority_applied_at"), 0, 0, 10 ** 10)
                        if count <= 0 and recent_applied_at >= since_ts:
                            count = 1
                        if count >= per_window:
                            limited_set.add(name)
                    if limited_set:
                        rate_limited_names = sorted(limited_set)
                        targets = [(name, desired) for name, desired in targets if name not in limited_set]
        ok_names = []
        errors = []

        def one(name, desired):
            try:
                raw_text = self._download_auth_file_text(rt["base"], rt["token"], name, rt["timeout"])
                payload = self.ns["safe_json_text"](raw_text)
                if not isinstance(payload, dict):
                    raise RuntimeError("auth file is not json object")
                payload["priority"] = int(desired)
                updated_text = json.dumps(payload, ensure_ascii=False, indent=2)
                self._upload_auth_file_text(rt["base"], rt["token"], name, updated_text, rt["timeout"])
                verify_text = self._download_auth_file_text(rt["base"], rt["token"], name, rt["timeout"])
                verify_payload = self.ns["safe_json_text"](verify_text)
                if int(verify_payload.get("priority") or 0) != int(desired):
                    raise RuntimeError("priority verify mismatch")
                return {"name": name, "ok": True}
            except Exception as exc:
                return {"name": name, "ok": False, "error": str(exc)}

        if targets:
            import concurrent.futures
            worker_hint = rt.get("workers") or rt.get("delete_workers") or 16
            workers = max(1, min(64, _i(worker_hint, 16, 1, 600), len(targets)))
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(one, name, desired) for name, desired in targets]
                for fut in concurrent.futures.as_completed(futures):
                    item = fut.result()
                    name = str(item.get("name") or "").strip()
                    if item.get("ok"):
                        ok_names.append(name)
                    else:
                        errors.append(f"{name}: {item.get('error')}")
        ok_names = _names(ok_names)
        if ok_names:
            applied_at = _now_ts()
            with self.lock:
                row_map = {
                    str(row.get("name") or "").strip(): row
                    for row in self.rows
                    if str(row.get("name") or "").strip()
                }
                for name in ok_names:
                    desired = (state_map.get(name) or {}).get("priority_desired")
                    if desired is None:
                        continue
                    row = row_map.get(name)
                    if row is None:
                        continue
                    row["priority"] = int(desired)
                    raw = row.get("raw")
                    if isinstance(raw, dict):
                        raw["priority"] = int(desired)
            self.credential_db.update_priority_records(
                [
                    {
                        "panel_id": panel_id,
                        "panel_name": panel_name,
                        "name": name,
                        "priority_current": (state_map.get(name) or {}).get("priority_desired"),
                        "priority_desired": (state_map.get(name) or {}).get("priority_desired"),
                        "priority_group": (state_map.get(name) or {}).get("priority_group"),
                        "last_priority_applied_at": applied_at,
                        "discovery_injected_at": (state_map.get(name) or {}).get("discovery_injected_at") or 0,
                        "discovery_cooldown_days": (state_map.get(name) or {}).get("discovery_cooldown_days") or 0,
                    }
                    for name in ok_names
                ],
                applied_at=applied_at,
            )
            self._db_append_events(
                [
                    {
                        "panel_id": panel_id,
                        "name": name,
                        "event_type": "priority_applied",
                        "event_source": str(source or "priority_sync_inline").strip() or "priority_sync_inline",
                        "status_key": "",
                        "payload": {
                            "priority_group": (state_map.get(name) or {}).get("priority_group"),
                            "priority_desired": (state_map.get(name) or {}).get("priority_desired"),
                        },
                        "created_at": applied_at,
                    }
                    for name in ok_names
                ]
            )
        return {
            "selected": len(selected),
            "updated": len(ok_names),
            "failed": len(errors),
            "rate_limited": len(rate_limited_names),
            "rate_limited_names": rate_limited_names,
            "ok_names": ok_names,
            "errors": errors,
        }

    def _repair_quota_priority_drift(self, limit=200, names=None, exclude_names=None, source="quota_priority_repair"):
        panel_id, _ = self._panel_meta()
        excluded = set(_names(exclude_names))
        selected = []
        if names is not None:
            state_map = self.credential_db.state_map(panel_id, names)
            for name in _names(names):
                if name in excluded:
                    continue
                row = state_map.get(name) or {}
                desired = row.get("priority_desired")
                current = row.get("priority_current")
                if not bool(row.get("quota_exhausted")) or desired is None:
                    continue
                if current is not None and int(current) == int(desired):
                    continue
                selected.append(name)
        else:
            for item in self.credential_db.quota_priority_drift_candidates(panel_id, limit=max(1, int(limit or 200))):
                name = str(item.get("name") or "").strip()
                if name and name not in excluded:
                    selected.append(name)
        selected = _names(selected)
        if not selected:
            return {"selected": 0, "updated": 0, "failed": 0, "ok_names": [], "errors": []}
        result = self._apply_priority_to_names(selected, source=source, bypass_rate_limit=True)
        ok_names = list(result.get("ok_names") or [])
        if ok_names:
            now_ts = _now_ts()
            self._db_append_events(
                [
                    {
                        "panel_id": panel_id,
                        "name": name,
                        "event_type": "quota_priority_repaired",
                        "event_source": source,
                        "status_key": "invalid_quota",
                        "payload": {"priority_group": "quota_exhausted"},
                        "created_at": now_ts,
                    }
                    for name in ok_names
                ]
            )
        return result

    def priority_only_sync_via_management(self, limit=2000):
        """Low-risk fallback: update only auth-file priority through CPA management API."""
        if not self.rows:
            self.refresh()
        self.sync_priority_state()
        panel_id, _ = self._panel_meta()
        db_map = self.credential_db.state_map(panel_id)
        selected = []
        for name, row in db_map.items():
            group = str(row.get("priority_group") or "").strip()
            is_invalid_401 = group == "invalid_401" or bool(row.get("invalid_401"))
            if not group:
                continue
            if not bool(row.get("present_remote")):
                continue
            if not is_invalid_401 and (not bool(row.get("enabled")) or bool(row.get("standby"))):
                continue
            desired = row.get("priority_desired")
            current = row.get("priority_current")
            if desired is None:
                continue
            if current is not None and int(current) == int(desired):
                continue
            selected.append(str(name or "").strip())
        selected = _names(selected)[: max(1, _i(limit, 2000, 1, 100000))]
        result = self._apply_priority_to_names(selected, source="priority_only_sync") if selected else {"selected": 0, "updated": 0, "failed": 0, "rate_limited": 0, "ok_names": [], "errors": []}
        return {
            "mode": "management_api_priority_only",
            "selected": len(selected),
            "updated": int(result.get("updated") or 0),
            "failed": int(result.get("failed") or len(result.get("errors") or [])),
            "rate_limited": int(result.get("rate_limited") or 0),
            "rate_limited_names": list(result.get("rate_limited_names") or []),
            "errors": list(result.get("errors") or []),
        }

    def _collect_quota_action_names(self, quota_results):
        if not quota_results:
            return [], []
        with self.lock:
            invalid_401_names = {
                str(row.get("name") or "").strip()
                for row in self.rows
                if row.get("invalid_401") and str(row.get("name") or "").strip()
            }
        invalid_names = []
        limit_only_names = []
        seen_invalid = set()
        seen_limit_only = set()
        for item in quota_results:
            name = str(item.get("name") or "").strip()
            if not name or not item.get("invalid_quota") or name in invalid_401_names:
                continue
            if name not in seen_invalid:
                seen_invalid.add(name)
                invalid_names.append(name)
            if str(item.get("quota_source") or "").strip() == "status_message" and name not in seen_limit_only:
                seen_limit_only.add(name)
                limit_only_names.append(name)
        return invalid_names, limit_only_names

    def _apply_quota_action_silent(self, names, rt, *, source="auto_quota_priority", limit_only_names=None):
        selected = _names(names)
        if not selected:
            return {
                "mode": str(rt.get("auto_quota") or "mark"),
                "selected": 0,
                "limit_only": 0,
                "priority_updated": 0,
                "closed": 0,
                "deleted": 0,
                "handled_total": 0,
            }
        mode = str(rt.get("auto_quota") or "mark").strip().lower()
        if mode not in {"close", "delete", "mark"}:
            mode = "mark"
        limit_only = set(_names(limit_only_names))
        priority_updated = closed = deleted = 0
        if mode == "delete":
            to_delete = [name for name in selected if name not in limit_only]
            mark_only = [name for name in selected if name in limit_only]
            if to_delete:
                deleted = self._delete_silent(to_delete, rt, source="auto_quota_delete")
            if mark_only:
                priority_updated = self._apply_quota_priority_silent(mark_only, source=source)
        elif mode == "close":
            closed = self._close_silent(selected, rt, source="auto_quota_close")
        else:
            priority_updated = self._apply_quota_priority_silent(selected, source=source)
        return {
            "mode": mode,
            "selected": len(selected),
            "limit_only": len(limit_only),
            "priority_updated": int(priority_updated or 0),
            "closed": int(closed or 0),
            "deleted": int(deleted or 0),
            "handled_total": int(priority_updated or 0) + int(closed or 0) + int(deleted or 0),
        }

    def problem_credentials_check(self, limit=None):
        """Use CPA's own runtime problem state instead of actively probing a frontier quota window."""
        rt = self._runtime(True)
        self._progress_start(
            "problem_credentials",
            1,
            label="有问题凭证处理",
            extra={"invalid_401": 0, "invalid_quota": 0, "handled_401": 0, "handled_quota": 0, **self._live_counts()},
        )
        try:
            self._progress_update_message("正在刷新 CPA auth-files，读取有问题凭证状态...")
            files = self.ns["fetch_auth_files"](rt["base"], rt["token"], rt["timeout"])
            reason_map = self._load_disabled_reason_map()
            panel_id, _ = self._panel_meta()
            db_map = self.credential_db.state_map(panel_id)
            stale_reason_names = []
            with self.lock:
                old = {x.get("name"): x for x in self.rows if x.get("name")}
                self._refresh_standby_for_files_locked(files)
                out = []
                for raw in files:
                    n = str(raw.get("name") or "").strip()
                    if not n:
                        continue
                    if (not raw.get("disabled")) and n in reason_map:
                        reason_entry = reason_map.get(n) or {}
                        reason_kind = _normalize_401_reason_kind(reason_entry.get("reason_kind"))
                        reason_source = str(reason_entry.get("source") or "").strip()
                        # review_401 现在就是“启用但低优先级”的观察名单；
                        # 不能因为 auth-file disabled=false 就把 401 观察记录当成 stale 清掉。
                        if reason_kind not in REVIEW_401_REASON_LABELS and reason_source not in {"auto_401_mark", "auto_401_close", "auto_401_delete", "auto_401_rescue"}:
                            stale_reason_names.append(n)
                    row = self._row_from_raw(raw, old.get(n) or {}, reason_map.get(n))
                    self._hydrate_row_quota_state_from_db(row, db_map.get(n) or {})
                    out.append(row)
                self.rows = sorted(out, key=lambda x: (x.get("name") or "").lower())
                if not self._quota_checks_enabled():
                    self._clear_quota_state_locked()
                self._cleanup_quota_recovery_retry_locked()
            if stale_reason_names:
                self._clear_disabled_reason_entries(stale_reason_names)
                self._clear_review_401_entries(stale_reason_names)
            if not self._quota_checks_enabled():
                self._clear_quota_output()
            self._db_sync_rows(mark_missing=True)
            self.sync_priority_state()
            now_ts = _now_ts()
            selected_limit = None
            if limit not in (None, "", 0):
                parsed_limit = _i(limit, 0, 0, 10 ** 9)
                selected_limit = parsed_limit if parsed_limit > 0 else None

            problem_items = []
            with self.lock:
                for row in self.rows:
                    raw = row.get("raw") or {}
                    info = self._classify_problem_auth_file(raw)
                    if not info:
                        continue
                    name = str(row.get("name") or "").strip()
                    if not name:
                        continue
                    problem_items.append({"name": name, "row": row, "info": info})
            if selected_limit:
                problem_items = problem_items[:selected_limit]
            self._progress_update_total(max(1, len(problem_items) + 4))

            invalid_401_names = []
            quota_names = []
            other_problem_names = []
            events = []
            with self.lock:
                row_map = {
                    str(row.get("name") or "").strip(): row
                    for row in self.rows
                    if str(row.get("name") or "").strip()
                }
                for item in problem_items:
                    name = item["name"]
                    row = row_map.get(name)
                    info = item.get("info") or {}
                    if row is None:
                        continue
                    kind = str(info.get("kind") or "").strip()
                    db_row = db_map.get(name) or {}
                    reason_message = str(info.get("reason_message") or "").strip()
                    reason_code = str(info.get("reason_code") or "").strip()
                    if kind == "invalid_401":
                        reason_kind = _normalize_401_reason_kind(info.get("reason_kind"))
                        reason_label = str(info.get("reason_label") or REVIEW_401_REASON_LABELS.get(reason_kind, "未分类")).strip()
                        row["invalid_401"] = True
                        row["invalid_quota"] = False
                        row["invalid_401_kind"] = reason_kind
                        row["invalid_401_label"] = reason_label
                        row["invalid_401_code"] = reason_code
                        row["invalid_401_message"] = reason_message
                        detail = reason_message or reason_code
                        row["check_error"] = f"{reason_label}: {detail}" if detail else reason_label
                        invalid_401_names.append(name)
                        if not bool(db_row.get("invalid_401")):
                            events.append(
                                {
                                    "panel_id": panel_id,
                                    "name": name,
                                    "event_type": "invalid_401_detected",
                                    "event_source": "problem_credentials",
                                    "status_key": "invalid_401",
                                    "payload": {
                                        "status_code": int(info.get("status_code") or 401),
                                        "reason_kind": reason_kind,
                                        "reason_label": reason_label,
                                        "reason_code": reason_code,
                                        "reason_message": reason_message,
                                        "source": "cpa_status",
                                    },
                                    "created_at": now_ts,
                                }
                            )
                    elif kind == "quota_exhausted" and self._quota_checks_enabled():
                        reset_at = _i(info.get("reset_at"), 0, 0, 10 ** 10)
                        if reset_at <= 0:
                            reset_at = _i(row.get("reset_at"), 0, 0, 10 ** 10)
                        if reset_at <= 0:
                            reset_at = _i(db_row.get("reset_at"), 0, 0, 10 ** 10)
                        if reset_at <= 0:
                            reset_at = _priority_reset_from_usage(self._usage(row))
                        row["invalid_quota"] = True
                        row["used_percent"] = 100
                        if row.get("primary_used_percent") is None:
                            row["primary_used_percent"] = 100
                        if row.get("individual_used_percent") is None:
                            row["individual_used_percent"] = 100
                        row["reset_at"] = reset_at
                        if reset_at and not row.get("primary_reset_at"):
                            row["primary_reset_at"] = reset_at
                        if reset_at and not row.get("individual_reset_at"):
                            row["individual_reset_at"] = reset_at
                        row["quota_source"] = "status_message"
                        row["check_error"] = "额度耗尽"
                        quota_names.append(name)
                        if not bool(db_row.get("quota_exhausted")):
                            events.append(
                                {
                                    "panel_id": panel_id,
                                    "name": name,
                                    "event_type": "quota_exhausted_detected",
                                    "event_source": "problem_credentials",
                                    "status_key": "invalid_quota",
                                    "payload": {
                                        "status_code": int(info.get("status_code") or 429),
                                        "used_percent": 100,
                                        "primary_used_percent": row.get("primary_used_percent"),
                                        "individual_used_percent": row.get("individual_used_percent"),
                                        "quota_source": "status_message",
                                        "reset_at": reset_at,
                                        "reason_message": reason_message,
                                        "source": "cpa_status",
                                    },
                                    "created_at": now_ts,
                                }
                            )
                    else:
                        other_problem_names.append(name)
            invalid_401_names = _names(invalid_401_names)
            quota_names = _names(quota_names)
            other_problem_names = _names(other_problem_names)

            if invalid_401_names:
                self._db_sync_rows(names=invalid_401_names, last_401_check_at=now_ts)
            if quota_names:
                self._db_sync_rows(names=quota_names, last_quota_check_at=now_ts)
            if events:
                self._db_append_events(events)
            touched_names = _names(invalid_401_names + quota_names)
            if touched_names:
                self.sync_priority_state(touched_names)

            self._progress_set_extra(invalid_401=len(invalid_401_names), invalid_quota=len(quota_names), **self._live_counts())

            self._progress_update_message(f"正在保持 {len(invalid_401_names)} 个401凭证启用并下调优先级、下调 {len(quota_names)} 个额度凭证...")
            enabled_401 = 0
            priority_401_updated = 0
            if invalid_401_names:
                # 401 凭证不再停用：写入核查/救援队列，保持启用，并沉到最低 priority。
                self._record_401_review_entries(invalid_401_names, source="auto_401_mark", status_code=401)
                with self.lock:
                    disabled_401_names = [
                        name for name in invalid_401_names
                        if bool((row_map.get(name) or {}).get("disabled"))
                    ]
                if disabled_401_names:
                    enabled_401 = self._enable_silent(disabled_401_names, rt, source="problem_credentials_401_keep_enabled")
                priority_401_updated = self._apply_invalid_401_priority_silent(invalid_401_names, source="problem_credentials_401")

            priority_updated = 0
            quota_errors = []
            if quota_names:
                priority_updated = self._apply_quota_priority_silent(quota_names, source="problem_credentials_quota")

            handled_401 = int(enabled_401 or 0) + int(priority_401_updated or 0)
            self._progress_set_extra(handled_401=handled_401, handled_quota=priority_updated, **self._live_counts())
            message = (
                f"有问题凭证处理完成: 发现={len(problem_items)} "
                f"401={len(invalid_401_names)} 启用={enabled_401} priority更新={priority_401_updated} "
                f"额度={len(quota_names)} priority更新={priority_updated} "
                f"其他暂不处理={len(other_problem_names)}"
            )
            self._progress_finish(message)
            self._log(
                "有问题凭证处理完成: "
                f"problem={len(problem_items)} bad401={len(invalid_401_names)} enabled401={enabled_401} priority401={priority_401_updated} "
                f"quota={len(quota_names)} priority_updated={priority_updated} "
                f"other={len(other_problem_names)} | {self._status_summary_text()}"
            )
            return {
                "selected": len(problem_items),
                "checked": len(problem_items),
                "problem_total": len(problem_items),
                "invalid_401": len(invalid_401_names),
                "handled_401": handled_401,
                "enabled_401": int(enabled_401 or 0),
                "priority_401_updated": int(priority_401_updated or 0),
                "invalid_quota": len(quota_names),
                "priority_updated": int(priority_updated or 0),
                "priority_repaired": 0,
                "quota_action": "mark",
                "quota_closed": 0,
                "quota_deleted": 0,
                "handled_quota": int(priority_updated or 0),
                "other_problem": len(other_problem_names),
                "limit": selected_limit or 0,
                "groups": [],
                "message": message,
                "errors": quota_errors,
            }
        except Exception as exc:
            self._progress_finish(f"有问题凭证处理失败: {exc}")
            raise

    def frontier_quota_check(self, limit=None):
        # Backward-compatible entrypoint: the old frontier quota sweep now processes
        # CPA's own "problem credential" state (401 + quota mixed together).
        return self.problem_credentials_check(limit=limit)

    def quota_recheck_due(self, limit=500):
        if not self.rows:
            self.refresh()
        self.sync_priority_state()
        panel_id, _ = self._panel_meta()
        due_meta = self.credential_db.due_quota_recheck_candidates(panel_id, now_ts=_now_ts(), grace_seconds=AUTO_QUOTA_RESET_GRACE_SECONDS, limit=limit)
        names = [str(item.get("name") or "").strip() for item in due_meta if str(item.get("name") or "").strip()]
        if not names:
            return {"selected": 0, "checked": 0, "recovered": 0, "still_quota": 0, "priority_updated": 0, "message": "当前没有到点恢复检查对象"}
        rt = self._runtime(True)
        cands = self._cands(names, include_closed=True)
        self._progress_start("quota_recheck_due", len(cands), label="到点恢复检查", extra={"invalid_quota": 0, **self._live_counts()})
        try:
            self._progress_update_message(f"正在复查 {len(cands)} 个到点额度账号...")
            ret = asyncio.run(
                self._quota_with_progress(
                    rt["base"],
                    rt["token"],
                    cands,
                    rt["ua"],
                    rt["chat_id"],
                    rt["quota_workers"],
                    rt["timeout"],
                    rt["retries"],
                    rt["weekly"],
                    rt["primary"],
                    track=True,
                    risk_source="quota_recheck_due",
                    risk_protective=True,
                )
            )
            self._apply_quota(ret)
            touched_names = [str(item.get("name") or "").strip() for item in ret if str(item.get("name") or "").strip()]
            self.sync_priority_state(touched_names)
            priority_result = self._apply_priority_to_names(touched_names, source="quota_recheck_due", bypass_rate_limit=True) if touched_names else {"updated": 0, "rate_limited": 0, "errors": []}
            still_quota = sorted({str(item.get("name") or "").strip() for item in ret if item.get("invalid_quota") and str(item.get("name") or "").strip()})
            recovered = sorted(set(touched_names) - set(still_quota))
            self._progress_set_extra(**self._live_counts())
            message = f"到点恢复检查完成: 检测={len(ret)} 恢复={len(recovered)} 仍耗尽={len(still_quota)} priority更新={int(priority_result.get('updated') or 0)}"
            self._progress_finish(message)
            return {
                "selected": len(names),
                "checked": len(ret),
                "recovered": len(recovered),
                "still_quota": len(still_quota),
                "priority_updated": int(priority_result.get("updated") or 0),
                "message": message,
                "errors": list(priority_result.get("errors") or []),
            }
        except Exception as exc:
            self._progress_finish(f"到点恢复检查失败: {exc}")
            raise

    def discovery_quota_probe(self, limit=None):
        """Very slow quota probe for discovery-layer credentials missing reset_at."""
        if not self._quota_checks_enabled():
            return {
                "selected": 0,
                "checked": 0,
                "reset_found": 0,
                "invalid_quota": 0,
                "priority_updated": 0,
                "skipped_runtime": 0,
                "quota_disabled": True,
                "message": QUOTA_CHECKS_DISABLED_MESSAGE,
                "errors": [],
            }
        if not self.rows:
            self.refresh()
        # 先全量重算一次本地 priority/cooldown，候选筛选才会使用最新 D 桶与逐日降温状态。
        self.sync_priority_state()
        panel_id, _ = self._panel_meta()
        rt = self._runtime(True)
        selected_limit = self._risk_guard_effective_discovery_limit(self._discovery_quota_probe_limit(limit))
        now_ts = _now_ts()
        due_meta = self.credential_db.discovery_quota_probe_candidates(
            panel_id,
            now_ts=now_ts,
            min_age_seconds=self._discovery_quota_probe_min_age_seconds(),
            retry_after_seconds=self._discovery_quota_probe_retry_seconds(),
            min_cooldown_days=self._discovery_quota_probe_min_cooldown_days(),
            credential_type=rt.get("target_type") or "",
            provider=rt.get("provider") or "",
            limit=selected_limit,
        )
        names = [str(item.get("name") or "").strip() for item in due_meta if str(item.get("name") or "").strip()]
        if not names:
            return {
                "selected": 0,
                "checked": 0,
                "reset_found": 0,
                "invalid_quota": 0,
                "priority_updated": 0,
                "skipped_runtime": 0,
                "quota_disabled": False,
                "message": "当前没有符合条件的发现层 reset_at 慢探测对象",
                "errors": [],
            }
        cands = self._cands(names, include_closed=False)
        cand_names = {str(item.get("name") or "").strip() for item in cands if str(item.get("name") or "").strip()}
        skipped_runtime = len([name for name in names if name not in cand_names])
        if not cands:
            return {
                "selected": len(names),
                "checked": 0,
                "reset_found": 0,
                "invalid_quota": 0,
                "priority_updated": 0,
                "skipped_runtime": skipped_runtime,
                "quota_disabled": False,
                "message": "发现层慢探测候选已被当前类型/Provider/停用/备用筛选排除",
                "errors": [],
            }
        workers = max(1, min(len(cands), self._risk_guard_effective_workers(self._discovery_quota_probe_workers())))
        self._progress_start(
            "discovery_quota_probe",
            len(cands),
            label="发现层 reset_at 慢探测",
            extra={
                "invalid_quota": 0,
                "reset_found": 0,
                "probe_workers": workers,
                "skipped_runtime": skipped_runtime,
                **self._live_counts(),
            },
        )
        try:
            ret = []
            canary_meta = {}

            def run_quota_batch(batch, source, message):
                if not batch:
                    return []
                self._progress_update_message(message)
                return asyncio.run(
                    self._quota_with_progress(
                        rt["base"],
                        rt["token"],
                        batch,
                        rt["ua"],
                        rt["chat_id"],
                        max(1, min(len(batch), workers)),
                        rt["timeout"],
                        rt["retries"],
                        rt["weekly"],
                        rt["primary"],
                        track=True,
                        risk_source=source,
                    )
                )

            canary_size = self._risk_guard_canary_size(cands, source="discovery_quota_probe")
            if canary_size > 0:
                canary = cands[:canary_size]
                ret.extend(run_quota_batch(
                    canary,
                    "discovery_quota_probe_canary",
                    f"Risk Guard canary：先慢速探测 {len(canary)} 个发现层账号（并发={max(1, min(len(canary), workers))}）...",
                ))
                canary_meta = self._risk_guard_canary_assess("discovery_quota_probe_canary", ret)
                if canary_meta.get("aborted"):
                    self._progress_update_message("Risk Guard canary 异常比例偏高，已停止本轮发现层慢探测")
                else:
                    rest = cands[canary_size:]
                    ret.extend(run_quota_batch(
                        rest,
                        "discovery_quota_probe",
                        f"正在慢速探测剩余 {len(rest)} 个发现层账号 reset_at（并发={workers}）...",
                    ))
            else:
                ret = run_quota_batch(
                    cands,
                    "discovery_quota_probe",
                    f"正在慢速探测 {len(cands)} 个发现层账号 reset_at（并发={workers}）...",
                )
            self._apply_quota(ret)
            touched_names = [str(item.get("name") or "").strip() for item in ret if str(item.get("name") or "").strip()]
            reset_found_names = sorted({
                str(item.get("name") or "").strip()
                for item in ret
                if str(item.get("name") or "").strip()
                and (
                    _i(item.get("reset_at"), 0, 0, 10 ** 10) > 0
                    or _i(item.get("primary_reset_at"), 0, 0, 10 ** 10) > 0
                    or _i(item.get("individual_reset_at"), 0, 0, 10 ** 10) > 0
                )
            })
            invalid_quota_names = sorted({
                str(item.get("name") or "").strip()
                for item in ret
                if item.get("invalid_quota") and str(item.get("name") or "").strip()
            })
            errors = [str(item.get("error") or "").strip() for item in ret if str(item.get("error") or "").strip()]
            if reset_found_names:
                self._progress_set_extra(reset_found=len(reset_found_names))
            self.sync_priority_state(touched_names)
            priority_result = self._apply_priority_to_names(touched_names, source="discovery_quota_probe") if touched_names else {"updated": 0, "rate_limited": 0, "errors": []}
            self._progress_set_extra(**self._live_counts())
            message = (
                f"发现层 reset_at 慢探测完成: 候选={len(names)} 检测={len(ret)} "
                f"拿到reset_at={len(reset_found_names)} 额度低层={len(invalid_quota_names)} "
                f"priority更新={int(priority_result.get('updated') or 0)}"
            )
            if int(priority_result.get("rate_limited") or 0) > 0:
                message += f" priority限速跳过={int(priority_result.get('rate_limited') or 0)}"
            if skipped_runtime:
                message += f" 筛选跳过={skipped_runtime}"
            if canary_meta.get("aborted"):
                message += f" RiskGuardCanary中止 bad={canary_meta.get('bad')}/{canary_meta.get('checked')}"
            self._progress_finish(message)
            return {
                "selected": len(names),
                "checked": len(ret),
                "reset_found": len(reset_found_names),
                "reset_found_names": reset_found_names,
                "invalid_quota": len(invalid_quota_names),
                "priority_updated": int(priority_result.get("updated") or 0),
                "skipped_runtime": skipped_runtime,
                "quota_disabled": False,
                "message": message,
                "errors": list(priority_result.get("errors") or []) + errors,
                "risk_guard_canary": dict(canary_meta or {}),
            }
        except Exception as exc:
            self._progress_finish(f"发现层 reset_at 慢探测失败: {exc}")
            raise

    def _record_delete_event(self, source, count):
        count = int(count or 0)
        if count <= 0:
            return
        panel_id, panel_name = self._panel_meta()
        _append_delete_history_event(self.delete_history_path, {
            "ts": _now_ts(),
            "panel_id": panel_id,
            "panel_name": panel_name,
            "source": str(source or "").strip() or "manual_delete",
            "count": count,
        })

    def _record_401_review_entries(self, names, source="auto_401_close", status_code=401):
        selected = set(_names(names))
        if not selected:
            return
        panel_id, panel_name = self._panel_meta()
        now_ts = _now_ts()
        entries = []
        with self.lock:
            for row in self.rows:
                name = str(row.get("name") or "").strip()
                if name not in selected:
                    continue
                entries.append({
                    "key": f"{panel_id}::{name}",
                    "panel_id": panel_id,
                    "panel_name": panel_name,
                    "name": name,
                    "account": str(row.get("account") or "").strip(),
                    "source": str(source or "auto_401_close").strip(),
                    "reason_kind": _normalize_401_reason_kind(row.get("invalid_401_kind")),
                    "reason_label": str(row.get("invalid_401_label") or REVIEW_401_REASON_LABELS.get(_normalize_401_reason_kind(row.get("invalid_401_kind")), "未分类")).strip(),
                    "reason_code": str(row.get("invalid_401_code") or "").strip(),
                    "reason_message": str(row.get("invalid_401_message") or "").strip(),
                    "last_seen_at": now_ts,
                    "last_status_code": int(status_code or 401),
                    "hit_count": 0,
                    "disabled": bool(row.get("disabled", True)),
                })
        _upsert_review_401_entries(self.review_401_path, entries)

    def _quota_checks_enabled(self):
        return bool(QUOTA_CHECKS_ENABLED)

    def _auto_quota_check_interval_minutes(self, rt=None):
        if rt is None:
            rt = self._runtime(False)
        return max(1, int(rt.get("auto_quota_intv") or DEFAULT_AUTO_QUOTA_CHECK_INTERVAL_MINUTES))

    def _frontier_quota_limit(self, limit=None):
        if limit not in (None, "", 0):
            return max(1, int(limit))
        panel_id, panel_name = self._panel_meta()
        with self.lock:
            panel_conf = dict(self.conf or {})
        configured = panel_conf.get("auto_frontier_quota_limit")
        if configured not in (None, "", 0):
            return max(1, int(configured))
        panel_text = f"{panel_id} {panel_name}".lower()
        if "team" in panel_text or "团队" in str(panel_name or ""):
            return AUTO_FRONTIER_QUOTA_LIMIT_TEAM
        return AUTO_FRONTIER_QUOTA_LIMIT

    def _discovery_quota_probe_limit(self, limit=None):
        if limit not in (None, "", 0):
            return _i(limit, DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_LIMIT, 1, 100)
        with self.lock:
            value = (self.conf or {}).get("auto_discovery_quota_probe_limit")
        return _i(value, DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_LIMIT, 1, 100)

    def _discovery_quota_probe_workers(self):
        with self.lock:
            value = (self.conf or {}).get("auto_discovery_quota_probe_workers")
        return _i(value, DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_WORKERS, 1, 5)

    def _discovery_quota_probe_min_age_seconds(self):
        with self.lock:
            value = (self.conf or {}).get("auto_discovery_quota_probe_min_age_hours")
        return _i(value, DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_AGE_HOURS, 0, 24 * 30) * 60 * 60

    def _discovery_quota_probe_retry_seconds(self):
        with self.lock:
            value = (self.conf or {}).get("auto_discovery_quota_probe_retry_hours")
        return _i(value, DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_RETRY_HOURS, 1, 24 * 30) * 60 * 60

    def _discovery_quota_probe_min_cooldown_days(self):
        with self.lock:
            value = (self.conf or {}).get("auto_discovery_quota_probe_min_cooldown_days")
        return _i(value, DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_COOLDOWN_DAYS, 0, 365)

    def _priority_write_limit_config(self):
        with self.lock:
            conf = dict(self.conf or {})
        return {
            "enabled": _b(conf.get("priority_write_limit_enabled", DEFAULT_PRIORITY_WRITE_LIMIT_ENABLED)),
            "per_window": _i(conf.get("priority_write_limit_per_day"), DEFAULT_PRIORITY_WRITE_LIMIT_PER_DAY, 0, 100),
            "window_seconds": _i(conf.get("priority_write_limit_window_hours"), DEFAULT_PRIORITY_WRITE_LIMIT_WINDOW_HOURS, 1, 24 * 30) * 60 * 60,
        }

    def _priority_write_limit_exempt(self, db_row):
        row = db_row or {}
        group = str(row.get("priority_group") or "").strip().lower()
        current = row.get("priority_current")
        desired = row.get("priority_desired")
        quota_recovery = (
            current is not None
            and desired is not None
            and _i(current, 0, 0, 10 ** 10) <= PRIORITY_QUOTA
            and _i(desired, 0, 0, 10 ** 10) > PRIORITY_QUOTA
        )
        return (
            bool(row.get("invalid_401"))
            or bool(row.get("quota_exhausted"))
            or group in {"invalid_401", "quota_exhausted"}
            or quota_recovery
        )

    def _risk_guard_config(self):
        with self.lock:
            conf = dict(self.conf or {})
        return {
            "enabled": _b(conf.get("risk_guard_enabled", DEFAULT_RISK_GUARD_ENABLED)),
            "touch_limit": _i(conf.get("risk_guard_touch_limit_per_day"), DEFAULT_RISK_GUARD_TOUCH_LIMIT_PER_DAY, 0, 100),
            "touch_window_seconds": _i(conf.get("risk_guard_touch_window_hours"), DEFAULT_RISK_GUARD_TOUCH_WINDOW_HOURS, 1, 24 * 30) * 60 * 60,
            "circuit_min_checked": _i(conf.get("risk_guard_circuit_min_checked"), DEFAULT_RISK_GUARD_CIRCUIT_MIN_CHECKED, 1, 100000),
            "degrade_ratio": _i(conf.get("risk_guard_degrade_ratio_percent"), DEFAULT_RISK_GUARD_DEGRADE_RATIO_PERCENT, 1, 100),
            "circuit_ratio": _i(conf.get("risk_guard_circuit_ratio_percent"), DEFAULT_RISK_GUARD_CIRCUIT_RATIO_PERCENT, 1, 100),
            "cooldown_seconds": _i(conf.get("risk_guard_cooldown_minutes"), DEFAULT_RISK_GUARD_COOLDOWN_MINUTES, 1, 24 * 60) * 60,
            "degraded_discovery_limit": _i(conf.get("risk_guard_degraded_discovery_limit"), DEFAULT_RISK_GUARD_DEGRADED_DISCOVERY_LIMIT, 1, 100),
            "degraded_workers": _i(conf.get("risk_guard_degraded_workers"), DEFAULT_RISK_GUARD_DEGRADED_WORKERS, 1, 5),
            "quarantine_seconds": _i(conf.get("risk_guard_quarantine_days"), DEFAULT_RISK_GUARD_QUARANTINE_DAYS, 0, 365) * 24 * 60 * 60,
            "canary_enabled": _b(conf.get("risk_guard_canary_enabled", DEFAULT_RISK_GUARD_CANARY_ENABLED)),
            "canary_size": _i(conf.get("risk_guard_canary_size"), DEFAULT_RISK_GUARD_CANARY_SIZE, 1, 100),
            "canary_min_candidates": _i(conf.get("risk_guard_canary_min_candidates"), DEFAULT_RISK_GUARD_CANARY_MIN_CANDIDATES, 1, 100000),
            "canary_bad_ratio": _i(conf.get("risk_guard_canary_bad_ratio_percent"), DEFAULT_RISK_GUARD_CANARY_BAD_RATIO_PERCENT, 1, 100),
        }

    def _risk_guard_snapshot(self):
        now_ts = _now_ts()
        cfg = self._risk_guard_config()
        with self.lock:
            circuit_until = int(self._risk_guard_circuit_until or 0)
            degraded_until = int(self._risk_guard_degraded_until or 0)
            reason = str(self._risk_guard_last_reason or "")
        return {
            "enabled": bool(cfg.get("enabled")),
            "circuit_open": bool(cfg.get("enabled")) and circuit_until > now_ts,
            "degraded": bool(cfg.get("enabled")) and degraded_until > now_ts,
            "circuit_until": circuit_until if circuit_until > now_ts else 0,
            "degraded_until": degraded_until if degraded_until > now_ts else 0,
            "reason": reason,
            "touch_limit_per_day": int(cfg.get("touch_limit") or 0),
            "canary_enabled": bool(cfg.get("canary_enabled")),
            "canary_size": int(cfg.get("canary_size") or 0),
        }

    def _risk_guard_is_degraded(self):
        if not bool(self._risk_guard_config().get("enabled")):
            return False
        with self.lock:
            return int(self._risk_guard_degraded_until or 0) > _now_ts()

    def _risk_guard_circuit_open(self):
        if not bool(self._risk_guard_config().get("enabled")):
            return False
        with self.lock:
            return int(self._risk_guard_circuit_until or 0) > _now_ts()

    def _risk_guard_status_code(self, result):
        try:
            return int(result.get("status_code"))
        except Exception:
            return 0

    def _risk_guard_result_is_bad(self, result, source="", protective=False):
        if not result:
            return False
        sc = self._risk_guard_status_code(result)
        err = str(result.get("error") or "").lower()
        if sc in (403, 429) or sc >= 500:
            return True
        if " 403" in err or " 429" in err or "forbidden" in err or "rate limit" in err or "too many" in err:
            return True
        if bool(result.get("error")) and not bool(result.get("risk_guard_skipped")):
            return True
        if not protective and bool(result.get("invalid_401")) and str(source or "") not in {"rescue_401", "quota_recheck_due"}:
            return True
        return False

    def _risk_guard_result_needs_quarantine(self, result):
        if not result or bool(result.get("risk_guard_skipped")):
            return False
        kind = _normalize_401_reason_kind(result.get("invalid_401_kind"))
        if kind in {"deactivated", "credential_issue"}:
            return True
        text = " ".join(
            str(result.get(key) or "")
            for key in ("error", "invalid_401_label", "invalid_401_code", "invalid_401_message")
        ).lower()
        return any(x in text for x in ("deactivated", "security", "challenge", "suspended", "disabled account"))

    def _risk_guard_filter_candidates(self, candidates, source="", protective=False):
        cands = list(candidates or [])
        cfg = self._risk_guard_config()
        if not cands or not bool(cfg.get("enabled")) or bool(protective):
            return cands, {"skipped_circuit": 0, "skipped_touch_limit": 0, "skipped_quarantine": 0}
        now_ts = _now_ts()
        if self._risk_guard_circuit_open():
            self._log(f"risk_guard 熔断中，跳过 {len(cands)} 个 {source or 'probe'} 候选")
            return [], {"skipped_circuit": len(cands), "skipped_touch_limit": 0, "skipped_quarantine": 0}
        names = [str(item.get("name") or item.get("id") or "").strip() for item in cands if str(item.get("name") or item.get("id") or "").strip()]
        if not names:
            return cands, {"skipped_circuit": 0, "skipped_touch_limit": 0, "skipped_quarantine": 0}
        panel_id, _ = self._panel_meta()
        skipped = set()
        quarantine_seconds = int(cfg.get("quarantine_seconds") or 0)
        if quarantine_seconds > 0:
            q_counts = self.credential_db.event_counts_since(
                panel_id,
                names,
                "risk_quarantined",
                since_ts=now_ts - quarantine_seconds,
            )
            skipped.update(name for name, count in q_counts.items() if int(count or 0) > 0)
        skipped_quarantine = len(skipped)
        touch_limit = int(cfg.get("touch_limit") or 0)
        if touch_limit > 0:
            t_counts = self.credential_db.event_counts_since(
                panel_id,
                names,
                "risk_touch",
                since_ts=now_ts - int(cfg.get("touch_window_seconds") or (24 * 60 * 60)),
            )
            skipped.update(name for name, count in t_counts.items() if int(count or 0) >= touch_limit)
        filtered = [
            item for item in cands
            if str(item.get("name") or item.get("id") or "").strip() not in skipped
        ]
        skipped_touch = max(0, len(cands) - len(filtered) - skipped_quarantine)
        if len(filtered) != len(cands):
            self._log(
                f"risk_guard 过滤 {source or 'probe'} 候选: 原始={len(cands)} 保留={len(filtered)} "
                f"触达上限={skipped_touch} 隔离={skipped_quarantine}"
            )
        return filtered, {"skipped_circuit": 0, "skipped_touch_limit": skipped_touch, "skipped_quarantine": skipped_quarantine}

    def _risk_guard_effective_workers(self, workers, protective=False):
        if bool(protective) or not self._risk_guard_is_degraded():
            return workers
        cfg = self._risk_guard_config()
        return max(1, min(int(workers or 1), int(cfg.get("degraded_workers") or DEFAULT_RISK_GUARD_DEGRADED_WORKERS)))

    def _risk_guard_effective_discovery_limit(self, limit):
        if not self._risk_guard_is_degraded():
            return limit
        cfg = self._risk_guard_config()
        return max(1, min(int(limit or 1), int(cfg.get("degraded_discovery_limit") or DEFAULT_RISK_GUARD_DEGRADED_DISCOVERY_LIMIT)))

    def _risk_guard_canary_size(self, candidates, source="", protective=False):
        cands = list(candidates or [])
        cfg = self._risk_guard_config()
        if (
            not cands
            or bool(protective)
            or not bool(cfg.get("enabled"))
            or not bool(cfg.get("canary_enabled"))
            or self._risk_guard_circuit_open()
        ):
            return 0
        size = int(cfg.get("canary_size") or DEFAULT_RISK_GUARD_CANARY_SIZE)
        min_candidates = int(cfg.get("canary_min_candidates") or DEFAULT_RISK_GUARD_CANARY_MIN_CANDIDATES)
        if size <= 0 or len(cands) <= size or len(cands) < min_candidates:
            return 0
        return max(1, min(size, len(cands)))

    def _risk_guard_canary_assess(self, source, results, *, protective=False):
        cfg = self._risk_guard_config()
        checked = 0
        bad = 0
        for result in results or []:
            if not result or bool(result.get("risk_guard_skipped")):
                continue
            name = str(result.get("name") or "").strip()
            if not name:
                continue
            checked += 1
            # Canary 的目标是拦截风控/限流/批量错误信号；普通 401 失效账号不应单独导致整轮中止。
            if self._risk_guard_result_is_bad(result, source=source, protective=True):
                bad += 1
        ratio = (bad * 100.0 / checked) if checked else 0.0
        abort = (
            bool(cfg.get("enabled"))
            and bool(cfg.get("canary_enabled"))
            and checked > 0
            and not bool(protective)
            and ratio >= int(cfg.get("canary_bad_ratio") or DEFAULT_RISK_GUARD_CANARY_BAD_RATIO_PERCENT)
        )
        mode = ""
        until = 0
        if abort:
            now_ts = _now_ts()
            until = now_ts + int(cfg.get("cooldown_seconds") or (DEFAULT_RISK_GUARD_COOLDOWN_MINUTES * 60))
            reason = f"{source}: canary_bad={bad}/{checked} ({ratio:.1f}%)"
            with self.lock:
                if ratio >= int(cfg.get("circuit_ratio") or DEFAULT_RISK_GUARD_CIRCUIT_RATIO_PERCENT):
                    self._risk_guard_circuit_until = max(int(self._risk_guard_circuit_until or 0), until)
                    self._risk_guard_degraded_until = max(int(self._risk_guard_degraded_until or 0), until)
                    mode = "circuit"
                else:
                    self._risk_guard_degraded_until = max(int(self._risk_guard_degraded_until or 0), until)
                    mode = "degraded"
                self._risk_guard_last_reason = reason
            end_text = datetime.fromtimestamp(until, PRIORITY_SHANGHAI_TZ).strftime("%Y-%m-%d %H:%M")
            if mode == "circuit":
                self._log(f"risk_guard canary 触发熔断: {reason}，停止本轮，冷却至 {end_text}")
            else:
                self._log(f"risk_guard canary 触发降速: {reason}，停止本轮，观察至 {end_text}")
        return {
            "enabled": bool(cfg.get("enabled")) and bool(cfg.get("canary_enabled")),
            "checked": checked,
            "bad": bad,
            "bad_ratio": round(ratio, 2),
            "threshold": int(cfg.get("canary_bad_ratio") or DEFAULT_RISK_GUARD_CANARY_BAD_RATIO_PERCENT),
            "aborted": bool(abort),
            "mode": mode,
            "until": int(until or 0),
            "source": str(source or ""),
        }

    def _risk_guard_after_results(self, source, results, *, protective=False):
        cfg = self._risk_guard_config()
        if not bool(cfg.get("enabled")):
            return {"checked": len(results or []), "bad": 0, "bad_ratio": 0.0, "quarantined": 0}
        now_ts = _now_ts()
        panel_id, _ = self._panel_meta()
        events = []
        checked = 0
        bad = 0
        quarantined = set()
        for result in results or []:
            name = str(result.get("name") or "").strip()
            if not name or bool(result.get("risk_guard_skipped")):
                continue
            checked += 1
            is_bad = self._risk_guard_result_is_bad(result, source=source, protective=protective)
            if is_bad:
                bad += 1
            events.append({
                "panel_id": panel_id,
                "name": name,
                "event_type": "risk_touch",
                "event_source": str(source or "probe"),
                "payload": {"status_code": result.get("status_code"), "error": str(result.get("error") or "")[:200]},
                "created_at": now_ts,
            })
            if is_bad:
                events.append({
                    "panel_id": panel_id,
                    "name": name,
                    "event_type": "risk_failure",
                    "event_source": str(source or "probe"),
                    "status_key": "risk_guard",
                    "payload": {"status_code": result.get("status_code"), "error": str(result.get("error") or "")[:200]},
                    "created_at": now_ts,
                })
            if self._risk_guard_result_needs_quarantine(result):
                quarantined.add(name)
                events.append({
                    "panel_id": panel_id,
                    "name": name,
                    "event_type": "risk_quarantined",
                    "event_source": str(source or "probe"),
                    "status_key": "risk_guard",
                    "payload": {
                        "reason_kind": _normalize_401_reason_kind(result.get("invalid_401_kind")),
                        "status_code": result.get("status_code"),
                        "message": str(result.get("invalid_401_message") or result.get("error") or "")[:300],
                    },
                    "created_at": now_ts,
                })
        if events:
            self._db_append_events(events)
        ratio = (bad * 100.0 / checked) if checked else 0.0
        if checked >= int(cfg.get("circuit_min_checked") or 0) and not bool(protective):
            until = now_ts + int(cfg.get("cooldown_seconds") or (6 * 60 * 60))
            if ratio >= int(cfg.get("circuit_ratio") or DEFAULT_RISK_GUARD_CIRCUIT_RATIO_PERCENT):
                with self.lock:
                    self._risk_guard_circuit_until = max(int(self._risk_guard_circuit_until or 0), until)
                    self._risk_guard_degraded_until = max(int(self._risk_guard_degraded_until or 0), until)
                    self._risk_guard_last_reason = f"{source}: bad={bad}/{checked} ({ratio:.1f}%)"
                self._log(f"risk_guard 熔断开启: {self._risk_guard_last_reason}，冷却至 {datetime.fromtimestamp(until, PRIORITY_SHANGHAI_TZ).strftime('%Y-%m-%d %H:%M')}")
            elif ratio >= int(cfg.get("degrade_ratio") or DEFAULT_RISK_GUARD_DEGRADE_RATIO_PERCENT):
                with self.lock:
                    self._risk_guard_degraded_until = max(int(self._risk_guard_degraded_until or 0), until)
                    self._risk_guard_last_reason = f"{source}: bad={bad}/{checked} ({ratio:.1f}%)"
                self._log(f"risk_guard 自动降速: {self._risk_guard_last_reason}，持续至 {datetime.fromtimestamp(until, PRIORITY_SHANGHAI_TZ).strftime('%Y-%m-%d %H:%M')}")
        return {"checked": checked, "bad": bad, "bad_ratio": round(ratio, 2), "quarantined": len(quarantined)}

    def _safe_json_obj(self, value):
        if isinstance(value, dict):
            return value
        try:
            parsed = self.ns["safe_json_text"](value) if isinstance(value, str) else {}
        except Exception:
            parsed = {}
        return parsed if isinstance(parsed, dict) else {}

    def _walk_problem_texts(self, value):
        texts = []
        if isinstance(value, dict):
            for item in value.values():
                texts.extend(self._walk_problem_texts(item))
        elif isinstance(value, list):
            for item in value:
                texts.extend(self._walk_problem_texts(item))
        elif value not in (None, ""):
            texts.append(str(value))
        return texts

    def _problem_status_text(self, raw):
        raw = raw or {}
        values = [
            raw.get("status"),
            raw.get("status_message"),
            raw.get("error"),
            raw.get("last_error"),
            raw.get("quota"),
        ]
        texts = []
        for value in values:
            if isinstance(value, str):
                texts.append(value)
                parsed = self._safe_json_obj(value)
                if parsed:
                    texts.extend(self._walk_problem_texts(parsed))
            else:
                texts.extend(self._walk_problem_texts(value))
        return " ".join(t for t in texts if t)

    def _problem_reset_at_from_raw(self, raw):
        raw = raw or {}
        candidates = []
        relative_seconds_candidates = []
        status_obj = self._safe_json_obj(raw.get("status_message"))
        quota_obj = raw.get("quota") if isinstance(raw.get("quota"), dict) else {}
        last_error_obj = raw.get("last_error") if isinstance(raw.get("last_error"), dict) else {}

        def collect(obj):
            if isinstance(obj, dict):
                for key, value in obj.items():
                    key_l = str(key or "").strip().lower()
                    if key_l in {
                        "resets_at",
                        "reset_at",
                        "resetat",
                        "next_recover_at",
                        "nextrecoverat",
                        "next_retry_after",
                        "nextretryafter",
                    }:
                        candidates.append(value)
                    elif key_l in {
                        "resets_in_seconds",
                        "reset_in_seconds",
                        "resetsinseconds",
                        "retry_after",
                        "retry_after_seconds",
                        "retryafter",
                        "retryafterseconds",
                    }:
                        relative_seconds_candidates.append(value)
                    collect(value)
            elif isinstance(obj, list):
                for item in obj:
                    collect(item)

        collect(status_obj)
        collect(quota_obj)
        collect(last_error_obj)
        for key in ("reset_at", "resets_at", "next_recover_at", "next_retry_after"):
            if key in raw:
                candidates.append(raw.get(key))
        for key in ("resets_in_seconds", "reset_in_seconds", "retry_after", "retry_after_seconds"):
            if key in raw:
                relative_seconds_candidates.append(raw.get(key))
        for value in candidates:
            ts = _coerce_unix_timestamp(value)
            if ts > 0:
                return ts
        now_ts = _now_ts()
        for value in relative_seconds_candidates:
            seconds = _i(value, 0, 0, 365 * 24 * 60 * 60)
            if seconds > 0:
                return int(now_ts + seconds)
        return 0

    def _classify_problem_auth_file(self, raw):
        """Classify CPA runtime problem status without making an active probe request."""
        raw = raw or {}
        if bool(raw.get("disabled")):
            return None
        status = str(raw.get("status") or "").strip().lower()
        status_message = str(raw.get("status_message") or "").strip()
        unavailable = bool(raw.get("unavailable"))
        if status not in ("error", "unavailable") and not unavailable and not status_message:
            return None

        text = self._problem_status_text(raw)
        merged = text.lower()
        reset_at = self._problem_reset_at_from_raw(raw)

        try:
            legacy_limit_like = bool(self.ns["_contains_limit_error"](raw.get("status_message"))) or bool(self.ns["_contains_limit_error"](raw))
        except Exception:
            legacy_limit_like = False
        explicit_quota_like = any(
            marker in merged
            for marker in (
                "usage_limit_reached",
                "insufficient_quota",
                "quota_exceeded",
                "quota exhausted",
                "usage limit",
                "plan_type",
                "resets_in_seconds",
            )
        )
        # CPA/上游偶尔会把临时 429 / rate limit 放进 status_message。
        # 这类没有 usage/quota/reset 语义的短期限流不应降到 quota_exhausted；
        # 只有明确 usage/quota 耗尽，或带 reset_at 的 limit 信号，才按额度耗尽处理。
        limit_reached_like = "limit_reached" in merged and "rate_limit_reached" not in merged
        quota_context_like = reset_at > 0 or any(
            marker in merged
            for marker in (
                "usage",
                "quota",
                "reset_at",
                "resets_at",
                "reset in",
                "plan_type",
            )
        )
        quota_like = explicit_quota_like or limit_reached_like or (legacy_limit_like and quota_context_like)
        if quota_like:
            return {
                "kind": "quota_exhausted",
                "reason_kind": "quota_exhausted",
                "reason_label": "额度耗尽",
                "reason_code": "usage_limit_reached" if "usage_limit_reached" in merged else "",
                "reason_message": status_message or "quota exhausted",
                "reset_at": reset_at,
                "status_code": 429,
            }

        deactivated_like = any(
            marker in merged
            for marker in (
                "payment_required",
                "workspace disabled",
                "workspace_user_disabled",
                "account_disabled",
                "user_disabled",
                "deactivated",
                "subscription inactive",
            )
        )
        auth_like = deactivated_like or any(
            marker in merged
            for marker in (
                "unauthorized",
                "401",
                "authentication_error",
                "auth_unavailable",
                "invalidated",
                "invalid token",
                "invalid_token",
                "token expired",
                "token_expired",
                "invalid session",
                "invalid_session",
                "credential",
                "signing in again",
                "sign in again",
            )
        )
        if auth_like:
            reason_kind = "deactivated" if deactivated_like else "credential_issue"
            reason_label = REVIEW_401_REASON_LABELS.get(reason_kind, "凭证失效")
            return {
                "kind": "invalid_401",
                "reason_kind": reason_kind,
                "reason_label": reason_label,
                "reason_code": "auth_unavailable" if "auth_unavailable" in merged else ("unauthorized" if "unauthorized" in merged else ""),
                "reason_message": status_message or ("payment_required" if deactivated_like else "unauthorized"),
                "reset_at": 0,
                "status_code": 401,
            }

        if status == "error" or unavailable:
            return {
                "kind": "other_problem",
                "reason_kind": "unknown",
                "reason_label": "其他有问题凭证",
                "reason_code": "",
                "reason_message": status_message or str(raw.get("status") or "error"),
                "reset_at": reset_at,
                "status_code": 0,
            }
        return None

    def _quota_check_runtime_snapshot(self):
        with QUOTA_CHECK_RUNTIME_LOCK:
            return _read_quota_check_runtime_unlocked(self.quota_check_runtime_path)

    def _quota_check_last_run_at(self):
        panel_id, _ = self._panel_meta()
        panels = self._quota_check_runtime_snapshot().get("panels") or {}
        entry = panels.get(panel_id) or {}
        return int(entry.get("last_checked_at") or 0)

    def _mark_quota_check_run(self, now_ts=None):
        panel_id, panel_name = self._panel_meta()
        checked_at = int(now_ts or time.time())
        with QUOTA_CHECK_RUNTIME_LOCK:
            data = _read_quota_check_runtime_unlocked(self.quota_check_runtime_path)
            panels = data.setdefault("panels", {})
            panels[panel_id] = {
                "panel_id": panel_id,
                "panel_name": panel_name,
                "last_checked_at": checked_at,
            }
            with open(self.quota_check_runtime_path, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        return checked_at

    def _quota_check_schedule(self, rt=None, now_ts=None):
        if rt is None:
            rt = self._runtime(False)
        now_ts = float(now_ts or time.time())
        interval_minutes = self._auto_quota_check_interval_minutes(rt)
        if not self._quota_checks_enabled():
            return {
                "due": False,
                "interval_minutes": interval_minutes,
                "last_run_at": 0,
                "next_ts": 0.0,
            }
        last_run_at = self._quota_check_last_run_at()
        next_ts = float(last_run_at) + interval_minutes * 60 if last_run_at > 0 else 0.0
        due = last_run_at <= 0 or next_ts <= now_ts
        return {
            "due": bool(due),
            "interval_minutes": interval_minutes,
            "last_run_at": int(last_run_at or 0),
            "next_ts": 0.0 if due else float(next_ts),
        }

    def _clear_quota_state_locked(self, names=None):
        selected = set(_names(names))
        for row in self.rows:
            name = str(row.get("name") or "").strip()
            if selected and name not in selected:
                continue
            row["invalid_quota"] = False
            row["used_percent"] = None
            row["primary_used_percent"] = None
            row["individual_used_percent"] = None
            row["primary_reset_at"] = None
            row["individual_reset_at"] = None
            row["reset_at"] = None
            row["quota_source"] = ""
        self._cleanup_quota_recovery_retry_locked()

    def _clear_quota_runtime_state(self, names=None):
        with self.lock:
            self._clear_quota_state_locked(names)

    def _clear_quota_output(self):
        self.ns["write_json_file"](
            self._out_path(self.conf.get("quota_output") or self.ns["DEFAULT_QUOTA_OUTPUT"]),
            [],
        )

    @staticmethod
    def _blank_disabled_reason_fields():
        return {
            "disabled_reason_source": "",
            "disabled_reason_kind": "",
            "disabled_reason_label": "",
            "disabled_reason_detail": "",
            "disabled_reason_code": "",
            "disabled_reason_message": "",
            "disabled_at": 0,
        }

    def _clear_disabled_reason_fields(self, row):
        if not isinstance(row, dict):
            return
        row.update(self._blank_disabled_reason_fields())

    def _apply_disabled_reason_to_row(self, row, entry):
        if not isinstance(row, dict) or not isinstance(entry, dict):
            return
        source = str(entry.get("source") or "").strip()
        reason_kind = _normalize_disabled_reason_kind(entry.get("reason_kind"), source=source)
        reason_label = str(entry.get("reason_label") or DISABLED_REASON_LABELS.get(reason_kind) or DISABLED_REASON_SOURCE_LABELS.get(source) or "未说明").strip()
        reason_detail = str(entry.get("reason_detail") or "").strip()
        reason_code = str(entry.get("reason_code") or "").strip()
        reason_message = str(entry.get("reason_message") or "").strip()
        row["disabled_reason_source"] = source
        row["disabled_reason_kind"] = reason_kind
        row["disabled_reason_label"] = reason_label
        row["disabled_reason_detail"] = reason_detail
        row["disabled_reason_code"] = reason_code
        row["disabled_reason_message"] = reason_message
        row["disabled_at"] = _i(entry.get("last_disabled_at"), _i(row.get("disabled_at"), 0, 0, 10 ** 10), 0, 10 ** 10)
        if reason_kind in REVIEW_401_REASON_LABELS:
            row["invalid_401"] = True
            row["invalid_401_kind"] = str(row.get("invalid_401_kind") or reason_kind)
            row["invalid_401_label"] = str(row.get("invalid_401_label") or reason_label)
            row["invalid_401_code"] = str(row.get("invalid_401_code") or reason_code)
            row["invalid_401_message"] = str(row.get("invalid_401_message") or reason_message)
            if not row.get("check_error"):
                detail = reason_message or reason_code
                row["check_error"] = f"{reason_label}: {detail}" if detail else reason_label
        elif reason_kind == "quota_exhausted":
            if not self._quota_checks_enabled():
                if not row.get("check_error"):
                    row["check_error"] = reason_detail or reason_label
                return
            row["invalid_quota"] = True
            if row.get("used_percent") is None:
                row["used_percent"] = entry.get("used_percent")
            if row.get("primary_used_percent") is None:
                row["primary_used_percent"] = entry.get("primary_used_percent")
            if row.get("individual_used_percent") is None:
                row["individual_used_percent"] = entry.get("individual_used_percent")
            if row.get("primary_reset_at") is None:
                row["primary_reset_at"] = entry.get("primary_reset_at")
            if row.get("individual_reset_at") is None:
                row["individual_reset_at"] = entry.get("individual_reset_at")
            if not row.get("quota_source"):
                row["quota_source"] = str(entry.get("quota_source") or "").strip()
            if not row.get("reset_at"):
                row["reset_at"] = entry.get("reset_at")
            if not row.get("check_error"):
                row["check_error"] = reason_detail or reason_label
        elif not row.get("check_error"):
            row["check_error"] = reason_detail or reason_label

    def _load_disabled_reason_map(self):
        panel_id, _ = self._panel_meta()
        with DISABLED_REASON_LOCK:
            payload = _read_disabled_reason_unlocked(self.disabled_reason_path)
        out = {}
        for item in payload.get("entries") or []:
            current_panel_id = str(item.get("panel_id") or "").strip()
            name = str(item.get("name") or "").strip()
            if not name or current_panel_id != panel_id:
                continue
            out[name] = dict(item)
        with REVIEW_401_LOCK:
            review_payload = _read_review_401_unlocked(self.review_401_path)
        for item in review_payload.get("entries") or []:
            current_panel_id = str(item.get("panel_id") or "").strip()
            name = str(item.get("name") or "").strip()
            if not name or current_panel_id != panel_id or name in out:
                continue
            out[name] = {
                "key": str(item.get("key") or f"{panel_id}::{name}").strip() or f"{panel_id}::{name}",
                "panel_id": current_panel_id,
                "panel_name": str(item.get("panel_name") or current_panel_id).strip(),
                "name": name,
                "account": str(item.get("account") or "").strip(),
                "source": str(item.get("source") or "auto_401_close").strip(),
                "reason_kind": _normalize_disabled_reason_kind(item.get("reason_kind"), source=item.get("source")),
                "reason_label": str(item.get("reason_label") or "").strip(),
                "reason_detail": str(item.get("reason_message") or item.get("reason_code") or "").strip(),
                "reason_code": str(item.get("reason_code") or "").strip(),
                "reason_message": str(item.get("reason_message") or "").strip(),
                "last_disabled_at": _i(item.get("last_seen_at"), 0, 0, 10 ** 10),
                "last_status_code": _i(item.get("last_status_code"), 401, 0, 999),
            }
        return out

    def _clear_disabled_reason_entries(self, names):
        selected = _names(names)
        if not selected:
            return
        panel_id, _ = self._panel_meta()
        _remove_disabled_reason_entries(self.disabled_reason_path, panel_id, selected)
        selected_set = set(selected)
        with self.lock:
            for row in self.rows:
                if str(row.get("name") or "").strip() in selected_set:
                    self._clear_disabled_reason_fields(row)

    def _clear_review_401_entries(self, names):
        selected = _names(names)
        if not selected:
            return
        panel_id, _ = self._panel_meta()
        _remove_review_401_entries(self.review_401_path, panel_id, selected)

    def _mark_review_401_observing(self, names, *, source="probe_recovered", status_code=200, message="探测恢复，进入观察期"):
        """Keep recovered 401 credentials in review/low-priority quarantine before full release."""
        selected = _names(names)
        if not selected:
            return {"selected": 0, "observing": [], "stable": [], "untracked": []}
        panel_id, _ = self._panel_meta()
        now_ts = _now_ts()
        with REVIEW_401_LOCK:
            payload = _read_review_401_unlocked(self.review_401_path)
        by_name = {
            str(item.get("name") or "").strip(): dict(item)
            for item in (payload.get("entries") or [])
            if str(item.get("panel_id") or "").strip() == panel_id and str(item.get("name") or "").strip()
        }
        updates = {}
        observing = []
        stable = []
        untracked = []
        for name in selected:
            entry = by_name.get(name)
            if not entry:
                untracked.append(name)
                continue
            observe_started_at = _i(entry.get("observe_started_at"), 0, 0, 10 ** 10) or now_ts
            observe_until = _i(entry.get("observe_until"), 0, 0, 10 ** 10)
            if observe_until <= 0:
                observe_until = observe_started_at + REVIEW_401_OBSERVE_SECONDS
            success_count = _i(entry.get("observed_success_count"), 0, 0, 10 ** 9) + 1
            is_stable = (
                success_count >= REVIEW_401_OBSERVE_SUCCESS_REQUIRED
                and now_ts >= observe_until
            )
            if is_stable:
                stable.append(name)
                continue
            observing.append(name)
            next_retry_at = max(now_ts + REVIEW_401_RESCUE_INTERVAL_SECONDS, observe_until)
            updates[name] = {
                "last_recovery_at": now_ts,
                "last_recovery_status": REVIEW_401_OBSERVE_STATUS,
                "last_recovery_message": str(message or "探测恢复，进入观察期").strip()[:500],
                "last_status_code": _i(status_code, 200, 0, 999),
                "last_seen_at": now_ts,
                "disabled": False,
                "observe_started_at": observe_started_at,
                "observe_until": observe_until,
                "observed_success_count": success_count,
                "last_success_at": now_ts,
                "next_retry_at": next_retry_at,
            }
        if updates:
            _update_review_401_rescue_state(self.review_401_path, panel_id, updates)
        if observing:
            # Observation is still part of 401 review, so keep it at priority=0.
            self._apply_invalid_401_priority_silent(observing, source=f"{source}_observe_low_priority")
        if stable:
            _remove_review_401_entries(self.review_401_path, panel_id, stable)
            self.sync_priority_state(stable)
            self._db_append_events(
                [
                    {
                        "panel_id": panel_id,
                        "name": name,
                        "event_type": "invalid_401_observed_stable",
                        "event_source": str(source or "probe_recovered").strip() or "probe_recovered",
                        "status_key": "active",
                        "payload": {
                            "observe_seconds": REVIEW_401_OBSERVE_SECONDS,
                            "success_required": REVIEW_401_OBSERVE_SUCCESS_REQUIRED,
                        },
                        "created_at": now_ts,
                    }
                    for name in stable
                ]
            )
        return {
            "selected": len(selected),
            "observing": observing,
            "stable": stable,
            "untracked": untracked,
        }

    def _record_disabled_reasons(self, names, source="manual_close", status_code=0):
        selected = set(_names(names))
        if not selected:
            return
        panel_id, panel_name = self._panel_meta()
        now_ts = _now_ts()
        entries = []
        with self.lock:
            for row in self.rows:
                name = str(row.get("name") or "").strip()
                if name not in selected:
                    continue
                reason_kind = "manual_close"
                reason_label = DISABLED_REASON_LABELS.get(reason_kind, "手动关闭")
                reason_detail = str(row.get("check_error") or "").strip()
                reason_code = ""
                reason_message = ""
                if row.get("invalid_401"):
                    reason_kind = _normalize_disabled_reason_kind(row.get("invalid_401_kind"), source=source)
                    reason_label = str(row.get("invalid_401_label") or REVIEW_401_REASON_LABELS.get(_normalize_401_reason_kind(row.get("invalid_401_kind")), "未分类")).strip()
                    reason_code = str(row.get("invalid_401_code") or "").strip()
                    reason_message = str(row.get("invalid_401_message") or "").strip()
                    reason_detail = reason_message or reason_code or reason_detail
                elif row.get("invalid_quota"):
                    reason_kind = "quota_exhausted"
                    reason_label = DISABLED_REASON_LABELS.get(reason_kind, "额度耗尽")
                    reason_detail = self._usage(row) or reason_detail
                elif str(source or "").strip() == "target_overflow_close":
                    reason_kind = "target_overflow"
                    reason_label = DISABLED_REASON_LABELS.get(reason_kind, "活跃目标平衡")
                    reason_detail = reason_detail or "超过活跃目标数，已停用并转入备用池"
                elif str(source or "").strip():
                    reason_label = DISABLED_REASON_SOURCE_LABELS.get(str(source or "").strip(), reason_label)
                entry = {
                    "key": f"{panel_id}::{name}",
                    "panel_id": panel_id,
                    "panel_name": panel_name,
                    "name": name,
                    "account": str(row.get("account") or "").strip(),
                    "source": str(source or "manual_close").strip() or "manual_close",
                    "reason_kind": reason_kind,
                    "reason_label": reason_label,
                    "reason_detail": str(reason_detail or "").strip(),
                    "reason_code": reason_code,
                    "reason_message": reason_message,
                    "used_percent": row.get("used_percent"),
                    "primary_used_percent": row.get("primary_used_percent"),
                    "individual_used_percent": row.get("individual_used_percent"),
                    "quota_source": str(row.get("quota_source") or "").strip(),
                    "reset_at": row.get("reset_at"),
                    "last_disabled_at": now_ts,
                    "last_status_code": _i(status_code, 0, 0, 999),
                }
                self._apply_disabled_reason_to_row(row, entry)
                entries.append(entry)
        _upsert_disabled_reason_entries(self.disabled_reason_path, entries)

    def _auto_quota_reset_enabled(self, rt=None):
        if not self._quota_checks_enabled():
            return False
        if rt is None:
            rt = self._runtime(False)
        return bool(rt.get("auto_recover_quota_reset"))

    @staticmethod
    def _quota_recovery_reset_ts(row):
        try:
            return float((row or {}).get("reset_at") or 0)
        except Exception:
            return 0.0

    def _quota_recovery_row_eligible(self, row):
        if not isinstance(row, dict):
            return False
        if row.get("standby"):
            return False
        if row.get("invalid_401"):
            return False
        if not row.get("invalid_quota"):
            return False
        return self._quota_recovery_reset_ts(row) > 0

    def _cleanup_quota_recovery_retry_locked(self):
        valid = set()
        for row in self.rows:
            name = str(row.get("name") or "").strip()
            if not name or not self._quota_recovery_row_eligible(row):
                continue
            valid.add(name)
        for name in list(self._quota_recovery_retry_after):
            if name not in valid:
                self._quota_recovery_retry_after.pop(name, None)

    def _set_quota_recovery_retry_locked(self, names, retry_at):
        ts = float(retry_at or 0)
        if ts <= 0:
            return
        for name in _names(names):
            self._quota_recovery_retry_after[name] = ts

    def _clear_quota_recovery_retry_locked(self, names):
        for name in _names(names):
            self._quota_recovery_retry_after.pop(name, None)

    def _quota_reset_recovery_plan_locked(self, now_ts=None):
        now_ts = float(now_ts or time.time())
        self._cleanup_quota_recovery_retry_locked()
        due = []
        next_ts = 0.0
        for row in self.rows:
            name = str(row.get("name") or "").strip()
            if not name or not self._quota_recovery_row_eligible(row):
                continue
            reset_ts = self._quota_recovery_reset_ts(row)
            ready_at = max(reset_ts + AUTO_QUOTA_RESET_GRACE_SECONDS,
                           float(self._quota_recovery_retry_after.get(name) or 0))
            if ready_at <= now_ts:
                due.append(name)
            elif not next_ts or ready_at < next_ts:
                next_ts = ready_at
        return {"due_names": sorted(set(due)), "next_ts": next_ts}

    def quota_reset_recovery_plan(self, now_ts=None):
        rt = self._runtime(False)
        if not self._auto_quota_reset_enabled(rt):
            return {"enabled": False, "due_names": [], "next_ts": 0.0}
        current_ts = _i(now_ts, _now_ts(), 0, 10 ** 10)
        with self.lock:
            has_rows = bool(self.rows)
            if has_rows:
                plan = self._quota_reset_recovery_plan_locked(current_ts)
        if has_rows:
            return {
                "enabled": True,
                "due_names": list(plan.get("due_names") or []),
                "next_ts": float(plan.get("next_ts") or 0),
            }
        panel_id, _ = self._panel_meta()
        due = self.credential_db.due_quota_recheck_candidates(panel_id, now_ts=current_ts, grace_seconds=AUTO_QUOTA_RESET_GRACE_SECONDS, limit=5000)
        summary = self.credential_db.quota_summary(panel_id, now_ts=current_ts, grace_seconds=AUTO_QUOTA_RESET_GRACE_SECONDS)
        return {
            "enabled": True,
            "due_names": [str(item.get("name") or "").strip() for item in due if str(item.get("name") or "").strip()],
            "next_ts": float(summary.get("next_recovery_at") or 0),
        }

    def quota_stats_snapshot(self, now_ts=None):
        if not self._quota_checks_enabled():
            return {
                "invalid_quota": 0,
                "pending_recovery": 0,
                "reset_known": 0,
                "due_now": 0,
                "standby_quota": 0,
                "next_reset_at": 0,
                "next_recovery_at": 0,
                "auto_recover_enabled": False,
            }
        now_ts = float(now_ts or time.time())
        rt = self._runtime(False)
        with self.lock:
            plan = self._quota_reset_recovery_plan_locked(now_ts) if self._auto_quota_reset_enabled(rt) else {"due_names": [], "next_ts": 0.0}
            invalid_quota = pending_recovery = reset_known = standby_quota = 0
            next_reset_at = 0
            for row in self.rows:
                if not row.get("invalid_quota"):
                    continue
                invalid_quota += 1
                if row.get("standby"):
                    standby_quota += 1
                    continue
                if row.get("invalid_401"):
                    continue
                reset_ts = int(self._quota_recovery_reset_ts(row) or 0)
                if reset_ts > 0:
                    pending_recovery += 1
                    reset_known += 1
                    if next_reset_at <= 0 or reset_ts < next_reset_at:
                        next_reset_at = reset_ts
        return {
            "invalid_quota": invalid_quota,
            "pending_recovery": pending_recovery,
            "reset_known": reset_known,
            "due_now": len(plan.get("due_names") or []),
            "standby_quota": standby_quota,
            "next_reset_at": int(next_reset_at or 0),
            "next_recovery_at": int(float(plan.get("next_ts") or 0) or 0),
            "auto_recover_enabled": bool(self._auto_quota_reset_enabled(rt)),
        }

    # ── progress tracking ────────────────────────────────────────

    def _progress_start(self, op, total, label="", phase="", phase_index=0, phase_total=0, extra=None):
        now = time.time()
        with self.lock:
            self.action_progress = {
                "op": str(op or ""), "op_label": str(label or op or ""),
                "running": True,
                "total": int(total or 0), "done": 0, "success": 0, "failed": 0,
                "last_name": "", "last_error": "", "message": "",
                "started_at": now, "updated_at": now, "ended_at": 0.0,
                "eta_seconds": -1,
                "phase": str(phase or ""), "phase_index": int(phase_index or 0),
                "phase_total": int(phase_total or 0),
                "extra": dict(extra or {}),
            }

    def _progress_tick(self, name, ok, err=""):
        with self.lock:
            p = self.action_progress
            if not p.get("running"):
                return
            p["done"] = int(p.get("done") or 0) + 1
            if ok:
                p["success"] = int(p.get("success") or 0) + 1
            else:
                p["failed"] = int(p.get("failed") or 0) + 1
            p["last_name"] = str(name or "")
            p["last_error"] = str(err or "")
            now = time.time()
            p["updated_at"] = now
            elapsed = now - float(p.get("started_at") or now)
            done = int(p.get("done") or 0)
            total = int(p.get("total") or 0)
            if done > 0 and total > done and elapsed > 0:
                p["eta_seconds"] = round((total - done) / (done / elapsed), 1)
            elif done >= total:
                p["eta_seconds"] = 0
            else:
                p["eta_seconds"] = -1

    def _progress_set_extra(self, **kw):
        with self.lock:
            p = self.action_progress
            ex = p.get("extra")
            if not isinstance(ex, dict):
                ex = {}
                p["extra"] = ex
            ex.update(kw)
            p["updated_at"] = time.time()

    def _progress_inc_extra(self, key, delta=1):
        with self.lock:
            p = self.action_progress
            ex = p.get("extra")
            if not isinstance(ex, dict):
                ex = {}
                p["extra"] = ex
            ex[key] = int(ex.get(key) or 0) + int(delta)
            p["updated_at"] = time.time()

    def _progress_update_phase(self, phase="", phase_index=0, phase_total=0):
        with self.lock:
            p = self.action_progress
            p["phase"] = str(phase or "")
            p["phase_index"] = int(phase_index or 0)
            p["phase_total"] = int(phase_total or 0)
            p["updated_at"] = time.time()

    def _progress_update_message(self, message):
        with self.lock:
            p = self.action_progress
            p["message"] = str(message or "")
            p["updated_at"] = time.time()

    def _progress_update_total(self, total):
        with self.lock:
            p = self.action_progress
            p["total"] = int(total or 0)
            p["updated_at"] = time.time()

    def _progress_finish(self, message=""):
        now = time.time()
        with self.lock:
            p = self.action_progress
            p["running"] = False
            p["message"] = str(message or "")
            p["updated_at"] = now
            p["ended_at"] = now
            p["eta_seconds"] = 0

    def progress_snapshot(self):
        with self.lock:
            snap = dict(self.action_progress)
            snap["extra"] = dict(snap.get("extra") or {})
            return snap

    # ── async helpers with progress ──────────────────────────────

    async def _set_disabled_with_progress(self, base_url, token, names, disabled, workers, timeout, track=False):
        aiohttp = self.ns["aiohttp"]
        mgmt_headers = self.ns["mgmt_headers"]
        safe_json_text = self.ns["safe_json_text"]

        async def set_one(session, sem, name):
            url = f"{base_url}/v0/management/auth-files/status"
            payload = {"name": name, "disabled": bool(disabled)}
            try:
                async with sem:
                    async with session.patch(url, headers={**mgmt_headers(token), "Content-Type": "application/json"}, json=payload, timeout=timeout) as resp:
                        text = await resp.text()
                        data = safe_json_text(text)
                        ok = resp.status == 200 and data.get("status") == "ok"
                        return {"name": name, "updated": ok, "disabled": bool(disabled), "status": resp.status, "error": None if ok else text[:200]}
            except Exception as e:
                return {"name": name, "updated": False, "disabled": bool(disabled), "status": None, "error": str(e)}

        connector = aiohttp.TCPConnector(limit=max(1, workers), limit_per_host=max(1, workers))
        client_timeout = aiohttp.ClientTimeout(total=max(1, timeout))
        sem = asyncio.Semaphore(max(1, workers))
        async with aiohttp.ClientSession(connector=connector, timeout=client_timeout, trust_env=True) as session:
            it = iter(names or [])
            running = set()
            out = []
            for _ in range(max(1, int(workers or 1))):
                try:
                    name = next(it)
                except StopIteration:
                    break
                running.add(asyncio.create_task(set_one(session, sem, name)))
            while running:
                done_set, running = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
                for task in done_set:
                    r = await task
                    out.append(r)
                    if track:
                        self._progress_tick(r.get("name"), bool(r.get("updated")), r.get("error") or "")
                    try:
                        name = next(it)
                    except StopIteration:
                        continue
                    running.add(asyncio.create_task(set_one(session, sem, name)))
        return out

    async def _probe_with_progress(self, base_url, token, candidates, ua, chat_id, workers, timeout, retries, track=False, **kwargs):
        risk_source = str(kwargs.pop("risk_source", "probe") or "probe")
        risk_protective = bool(kwargs.pop("risk_protective", False))
        risk_bypass = bool(kwargs.pop("risk_bypass", False))
        if not risk_bypass:
            candidates, _risk_meta = self._risk_guard_filter_candidates(candidates, source=risk_source, protective=risk_protective)
            workers = self._risk_guard_effective_workers(workers, protective=risk_protective)
        if not track or not candidates:
            results = await self.ns["probe_accounts"](base_url, token, candidates, ua, chat_id, workers, timeout, retries, **kwargs) if candidates else []
            if not risk_bypass:
                self._risk_guard_after_results(risk_source, results, protective=risk_protective)
            return results

        aiohttp = self.ns["aiohttp"]
        mgmt_headers = self.ns["mgmt_headers"]
        safe_json_text = self.ns["safe_json_text"]
        build_probe_payload = self.ns["build_probe_payload"]
        classify_401_response = self.ns["classify_401_response"]
        extract_chatgpt_account_id = self.ns["extract_chatgpt_account_id"]
        get_item_type = self.ns["get_item_type"]

        refreshed_by_auth_index = kwargs.get("refreshed_by_auth_index") or {}
        refresh_candidates = kwargs.get("refresh_candidates", True) and self._quota_checks_enabled()
        if refresh_candidates:
            try:
                refreshed_files = self.ns["refresh_quota_source"](base_url, token, timeout)
                refreshed_by_auth_index = {f.get("auth_index"): f for f in refreshed_files if f.get("auth_index")}
            except Exception:
                pass

        refreshed_candidates = [refreshed_by_auth_index.get(item.get("auth_index")) or item for item in candidates]

        async def probe_one(session, sem, item):
            auth_index = item.get("auth_index")
            name = item.get("name") or item.get("id")
            result = {"name": name, "account": item.get("account") or item.get("email") or "",
                      "auth_index": auth_index, "provider": item.get("provider"),
                      "type": get_item_type(item), "status_code": None, "invalid_401": False,
                      "invalid_401_kind": "", "invalid_401_label": "", "invalid_401_code": "",
                      "invalid_401_message": "", "error": None}
            if not auth_index:
                result["error"] = "missing auth_index"
                self._progress_tick(name, False, "missing auth_index")
                return result
            chatgpt_account_id = extract_chatgpt_account_id(item) or chat_id
            payload = build_probe_payload(auth_index, ua, chatgpt_account_id)
            for attempt in range(retries + 1):
                try:
                    async with sem:
                        async with session.post(f"{base_url}/v0/management/api-call",
                                                headers={**mgmt_headers(token), "Content-Type": "application/json"},
                                                json=payload, timeout=timeout) as resp:
                            text = await resp.text()
                            if resp.status >= 400:
                                raise RuntimeError(f"api-call http {resp.status}: {text[:200]}")
                            data = safe_json_text(text)
                            sc = data.get("status_code")
                            result["status_code"] = sc
                            if sc == 401 and attempt < retries:
                                continue
                            reason = classify_401_response(data) if sc in (401, 402) else {}
                            result["invalid_401"] = (sc == 401) or (sc == 402 and str(reason.get("kind") or "") == "deactivated")
                            if result["invalid_401"]:
                                result["invalid_401_kind"] = str(reason.get("kind") or "")
                                result["invalid_401_label"] = str(reason.get("label") or "")
                                result["invalid_401_code"] = str(reason.get("code") or "")
                                result["invalid_401_message"] = str(reason.get("message") or "")
                            result["error"] = None if sc is not None else "missing status_code"
                            if result["invalid_401"]:
                                self._progress_inc_extra("invalid_401")
                            self._progress_tick(name, not result["invalid_401"], "")
                            return result
                except Exception as e:
                    result["error"] = str(e)
                    if attempt >= retries:
                        self._progress_tick(name, False, str(e))
                        return result
            self._progress_tick(name, False, result.get("error") or "")
            return result

        connector = aiohttp.TCPConnector(limit=max(1, workers), limit_per_host=max(1, workers))
        client_timeout = aiohttp.ClientTimeout(total=max(1, timeout))
        sem = asyncio.Semaphore(max(1, workers))
        async with aiohttp.ClientSession(connector=connector, timeout=client_timeout, trust_env=True) as session:
            out = await self.ns["_run_bounded"](refreshed_candidates, max(1, workers), lambda item: probe_one(session, sem, item))
        if not risk_bypass:
            self._risk_guard_after_results(risk_source, out, protective=risk_protective)
        return out

    async def _quota_with_progress(self, base_url, token, candidates, ua, chat_id, workers, timeout, retries, weekly, primary, track=False, **kwargs):
        risk_source = str(kwargs.pop("risk_source", "quota") or "quota")
        risk_protective = bool(kwargs.pop("risk_protective", False))
        risk_bypass = bool(kwargs.pop("risk_bypass", False))
        if not self._quota_checks_enabled():
            return []
        if not risk_bypass:
            candidates, _risk_meta = self._risk_guard_filter_candidates(candidates, source=risk_source, protective=risk_protective)
            workers = self._risk_guard_effective_workers(workers, protective=risk_protective)
        if not track or not candidates:
            results = await self.ns["check_quota_accounts"](base_url, token, candidates, ua, chat_id, workers, timeout, retries, weekly, primary, **kwargs) if candidates else []
            if not risk_bypass:
                self._risk_guard_after_results(risk_source, results, protective=risk_protective)
            return results
        results = await self.ns["check_quota_accounts"](base_url, token, candidates, ua, chat_id, workers, timeout, retries, weekly, primary, **kwargs)
        for r in results:
            ok = not r.get("invalid_quota") and not r.get("error")
            if r.get("invalid_quota"):
                self._progress_inc_extra("invalid_quota")
            self._progress_tick(r.get("name"), ok, r.get("error") or "")
        if not risk_bypass:
            self._risk_guard_after_results(risk_source, results, protective=risk_protective)
        return results

    async def _delete_with_progress(self, base_url, token, names, workers, timeout, track=False):
        if not track or not names:
            return await self.ns["delete_names"](base_url, token, names, workers, timeout)
        import urllib.parse
        aiohttp = self.ns["aiohttp"]
        mgmt_headers = self.ns["mgmt_headers"]
        safe_json_text = self.ns["safe_json_text"]

        async def delete_one(session, sem, name):
            encoded = urllib.parse.quote(name, safe="")
            url = f"{base_url}/v0/management/auth-files?name={encoded}"
            try:
                async with sem:
                    async with session.delete(url, headers=mgmt_headers(token), timeout=timeout) as resp:
                        text = await resp.text()
                        data = safe_json_text(text)
                        ok = resp.status == 200 and data.get("status") == "ok"
                        self._progress_tick(name, ok, "" if ok else text[:200])
                        return {"name": name, "deleted": ok, "status": resp.status, "error": None if ok else text[:200]}
            except Exception as e:
                self._progress_tick(name, False, str(e))
                return {"name": name, "deleted": False, "status": None, "error": str(e)}

        connector = aiohttp.TCPConnector(limit=max(1, workers), limit_per_host=max(1, workers))
        client_timeout = aiohttp.ClientTimeout(total=max(1, timeout))
        sem = asyncio.Semaphore(max(1, workers))
        async with aiohttp.ClientSession(connector=connector, timeout=client_timeout, trust_env=True) as session:
            out = await self.ns["_run_bounded"](names, max(1, workers), lambda n: delete_one(session, sem, n))
        return out

    # ── runtime / config ─────────────────────────────────────────

    def _runtime(self, need=False):
        c = dict(self.conf)
        base = str(c.get("base_url") or "").strip().rstrip("/")
        token = str(c.get("token") or c.get("cpa_password") or "").strip()
        auto_interval = c.get("auto_interval_minutes")
        if auto_interval is None:
            auto_interval = c.get("auto_check_interval_minutes")
        auto_quota_interval = c.get("auto_quota_check_interval_minutes")
        if auto_quota_interval is None:
            auto_quota_interval = c.get("quota_check_interval_minutes")
        auto_401_raw = str(c.get("auto_action_401") or c.get("auto_401_action") or "仅标记").strip().lower()
        auto_quota_raw = str(c.get("auto_action_quota") or c.get("auto_quota_action") or "").strip().lower()
        auto_fill = c.get("auto_allow_scan_closed")
        if auto_fill is None:
            auto_fill = c.get("auto_allow_closed_scan", False)
        auto_recover_quota_reset = c.get("auto_recover_quota_reset")
        if auto_recover_quota_reset is None:
            auto_recover_quota_reset = c.get("auto_recover_quota_resets", False)
        if need:
            if not base.lower().startswith(("http://", "https://")):
                raise RuntimeError("base_url 必须是 http:// 或 https://")
            if not token:
                raise RuntimeError("token / cpa_password 不能为空")
        return {
            "base": base, "token": token,
            "target_type": str(c.get("target_type") or self.ns["DEFAULT_TARGET_TYPE"]).strip().lower(),
            "provider": str(c.get("provider") or "").strip().lower(),
            "ua": str(c.get("user_agent") or self.ns["DEFAULT_UA"]),
            "chat_id": str(c.get("chatgpt_account_id") or "").strip(),
            "timeout": _i(c.get("timeout"), self.ns["DEFAULT_TIMEOUT"], 3, 120),
            "workers": _i(c.get("workers"), self.ns["DEFAULT_WORKERS"], 1, 600),
            "quota_workers": _i(c.get("quota_workers"), self.ns["DEFAULT_QUOTA_WORKERS"], 1, 600),
            "close_workers": _i(c.get("close_workers"), self.ns["DEFAULT_CLOSE_WORKERS"], 1, 300),
            "enable_workers": _i(c.get("enable_workers"), self.ns["DEFAULT_ENABLE_WORKERS"], 1, 300),
            "delete_workers": _i(c.get("delete_workers"), self.ns["DEFAULT_DELETE_WORKERS"], 1, 300),
            "retries": _i(c.get("retries"), self.ns["DEFAULT_RETRIES"], 0, 5),
            "weekly": _i(c.get("weekly_quota_threshold"), self.ns["DEFAULT_QUOTA_THRESHOLD"], 0, 100),
            "primary": _i(c.get("primary_quota_threshold"), self.ns["DEFAULT_QUOTA_THRESHOLD"], 0, 100),
            "auto_intv": _i(auto_interval, 30, 1, 1440),
            "auto_quota_intv": _i(auto_quota_interval, DEFAULT_AUTO_QUOTA_CHECK_INTERVAL_MINUTES, 1, 10080),
            # 401 统一固定为仅标记：不停用/不删除，保持启用并降到最低优先级，由 CPA 持续接管重取 AT。
            "auto_401": "mark",
            "auto_quota": "mark" if not self._quota_checks_enabled() else ("delete" if auto_quota_raw in ("delete", "del", "remove", "删除") else ("mark" if auto_quota_raw in ("mark", "only_mark", "仅标记") else "close")),
            "auto_401_actionable_reason_kinds": _normalize_reason_kind_list(
                c.get("auto_401_actionable_reason_kinds"),
                default=DEFAULT_AUTO_401_ACTIONABLE_REASON_KINDS,
            ),
            "auto_401_unknown_threshold": _i(c.get("auto_401_unknown_threshold"), DEFAULT_AUTO_401_UNKNOWN_THRESHOLD, 1, 10),
            "auto_401_unknown_min_age_seconds": _i(
                c.get("auto_401_unknown_min_age_seconds"),
                DEFAULT_AUTO_401_UNKNOWN_MIN_AGE_SECONDS,
                0,
                7 * 24 * 60 * 60,
            ),
            "auto_401_safety_min_checked": _i(
                c.get("auto_401_safety_min_checked"),
                DEFAULT_AUTO_401_SAFETY_MIN_CHECKED,
                1,
                100000,
            ),
            "auto_401_safety_bad_ratio_percent": _i(
                c.get("auto_401_safety_bad_ratio_percent"),
                DEFAULT_AUTO_401_SAFETY_BAD_RATIO_PERCENT,
                1,
                100,
            ),
            "auto_401_safety_unknown_ratio_percent": _i(
                c.get("auto_401_safety_unknown_ratio_percent"),
                DEFAULT_AUTO_401_SAFETY_UNKNOWN_RATIO_PERCENT,
                1,
                100,
            ),
            "auto_fill": _b(auto_fill),
            "auto_target": _i(c.get("auto_keep_active_count"), 0, 0, 99999),
            "auto_recover_quota_reset": False if not self._quota_checks_enabled() else _b(auto_recover_quota_reset),
        }

    def _save(self):
        self.ns["write_json_file"](self.config_path, self.conf)

    def _persist_auto_enabled(self, enabled):
        enabled = bool(enabled)
        with self.lock:
            current = bool(self.conf.get("auto_enabled"))
            if current == enabled:
                return False
            self.conf["auto_enabled"] = enabled
        try:
            self._save()
        except Exception:
            with self.lock:
                self.conf["auto_enabled"] = current
            raise
        return True

    def _out_path(self, value):
        p = str(value or "").strip()
        if not p:
            p = "output.json"
        path = self.ns["Path"](p)
        if path.is_absolute():
            return path
        base_dir = self.ns["Path"](self.config_path).resolve().parent if self.config_path else self.ns["Path"](self.ns["HERE"])
        return base_dir / p

    def update_conf(self, data):
        if not isinstance(data, dict):
            return
        with self.lock:
            self.conf.update(data)
            self.conf["token"] = str(self.conf.get("token") or self.conf.get("cpa_password") or "").strip()
            self.conf["cpa_password"] = self.conf["token"]
            self.conf["target_type"] = str(self.conf.get("target_type") or self.ns["DEFAULT_TARGET_TYPE"]).strip().lower()
            self.conf["provider"] = str(self.conf.get("provider") or "").strip().lower()
            if "auto_check_interval_minutes" in self.conf:
                self.conf["auto_interval_minutes"] = _i(self.conf.get("auto_check_interval_minutes"), 30, 1, 1440)
            if "auto_401_action" in self.conf:
                self.conf["auto_action_401"] = "仅标记"
            self.conf["auto_action_401"] = "仅标记"
            if "auto_quota_action" in self.conf:
                aq = str(self.conf.get("auto_quota_action") or "").strip().lower()
                if aq in ("delete", "del", "remove", "删除"):
                    self.conf["auto_action_quota"] = "删除"
                elif aq in ("mark", "only_mark", "仅标记"):
                    self.conf["auto_action_quota"] = "仅标记"
                else:
                    self.conf["auto_action_quota"] = "关闭"
            if "auto_allow_closed_scan" in self.conf:
                self.conf["auto_allow_scan_closed"] = bool(self.conf.get("auto_allow_closed_scan"))
            if "auto_recover_quota_resets" in self.conf and "auto_recover_quota_reset" not in self.conf:
                self.conf["auto_recover_quota_reset"] = bool(self.conf.get("auto_recover_quota_resets"))
            if "auto_recover_quota_reset" in self.conf:
                self.conf["auto_recover_quota_reset"] = bool(self.conf.get("auto_recover_quota_reset"))
            self.conf.pop("auto_check_interval_minutes", None)
            self.conf.pop("auto_401_action", None)
            self.conf.pop("auto_quota_action", None)
            self.conf.pop("auto_allow_closed_scan", None)
            self.conf.pop("auto_recover_quota_resets", None)
            if not self._quota_checks_enabled():
                self.conf["auto_recover_quota_reset"] = False
        self._save()

    # ── standby management ───────────────────────────────────────

    def _standby_path(self):
        return self._out_path(self.conf.get("standby_output") or self.ns["DEFAULT_STANDBY_OUTPUT"])

    def _load_standby(self):
        with self.lock:
            self._set_standby_locked(self._load_standby_names())

    def _save_standby(self):
        with self.lock:
            cleaned = self._set_standby_locked(self.standby)
        self.ns["write_json_file"](self._standby_path(), sorted(cleaned))

    def _load_standby_names(self):
        names = set()
        for item in self._load_standby_entries():
            name = self._standby_entry_name(item)
            if name:
                names.add(name)
        return names

    def _load_standby_entries(self):
        p = self._standby_path()
        if not p.exists():
            legacy = self.conf.get("standby_accounts") or []
            return list(legacy) if isinstance(legacy, list) else []
        try:
            with open(p, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _standby_entry_name(self, item):
        if isinstance(item, dict):
            name = str(item.get("name") or "").strip()
            if name:
                return name
            raw = item.get("raw")
            if isinstance(raw, dict):
                return str(raw.get("name") or "").strip()
            return ""
        return str(item or "").strip()

    def _standby_entry_keys(self, item):
        values = []
        if isinstance(item, dict):
            for key in ("name", "account", "email", "auth_index", "authIndex"):
                values.append(item.get(key))
            raw = item.get("raw")
            if isinstance(raw, dict):
                for key in ("name", "account", "email", "auth_index", "authIndex"):
                    values.append(raw.get(key))
        else:
            values.append(item)
        return {str(v).strip() for v in values if str(v or "").strip()}

    def _resolve_standby_names_for_files(self, files):
        entries = self._load_standby_entries()
        if not entries:
            return set()
        lookup = set()
        for item in entries:
            lookup.update(self._standby_entry_keys(item))
        if not lookup:
            return set()
        resolved = set()
        for item in (files or []):
            name = str((item or {}).get("name") or "").strip()
            if name and self._standby_entry_keys(item) & lookup:
                resolved.add(name)
        return resolved

    def _set_standby_locked(self, names):
        cleaned = {str(n).strip() for n in (names or set()) if str(n or "").strip()}
        self.standby = cleaned
        for row in self.rows:
            row["standby"] = str(row.get("name") or "").strip() in cleaned
        return cleaned

    def _refresh_standby_for_files_locked(self, files):
        return self._set_standby_locked(self._resolve_standby_names_for_files(files))

    def _refresh_standby_from_rows_locked(self):
        files = [row.get("raw") for row in self.rows if isinstance(row.get("raw"), dict)]
        return self._refresh_standby_for_files_locked(files) if files else self._set_standby_locked(self._load_standby_names())

    # ── bucket / display helpers ─────────────────────────────────

    def _bucket(self, a):
        if a.get("invalid_401"):
            return "invalid_401"
        if a.get("standby"):
            return "standby"
        if a.get("disabled"):
            return "closed"
        if self._quota_checks_enabled() and a.get("invalid_quota"):
            return "invalid_quota"
        s = str(a.get("status") or "unknown").lower()
        return "active" if s in ("active", "error") or a.get("stream_error_active") else "unknown"

    def _bucket_text(self, k):
        return {"invalid_401": "401无效", "standby": "备用", "closed": "已关闭", "invalid_quota": "额度耗尽", "active": "活跃", "unknown": "未知"}.get(k, k)

    def _usage(self, a):
        if not self._quota_checks_enabled():
            return ""
        if a.get("used_percent") is None:
            return ""
        src = {"weekly": "周", "5hour": "5小时", "remaining": "剩余", "status_message": "状态", "weekly_limit": "周限额", "5hour_limit": "5小时限额", "rate_limit_flag": "限流"}.get(str(a.get("quota_source") or ""), "-")
        parts = [f"使用率: {a.get('used_percent')}%"]
        if a.get("individual_used_percent") is not None:
            parts.append(f"周: {a.get('individual_used_percent')}%")
        if a.get("primary_used_percent") is not None:
            parts.append(f"5小时: {a.get('primary_used_percent')}%")
        rt = _rst(a.get("reset_at"))
        if rt:
            parts.append(f"重置: {rt}")
        parts.append(f"来源: {src}")
        return " | ".join(parts)

    def _status_text(self, row, bucket=None):
        bucket = bucket or self._bucket(row)
        if not row.get("disabled"):
            return self._bucket_text(bucket)
        if row.get("invalid_401"):
            return "已停用(401)"
        if self._quota_checks_enabled() and row.get("invalid_quota"):
            return "已停用(额度)"
        if row.get("standby"):
            return "已停用(备用)"
        return "已停用"

    def _error_text(self, row):
        base_error = str(row.get("check_error") or "").strip()
        if not row.get("disabled"):
            return base_error[:240]
        reason_label = str(row.get("disabled_reason_label") or "").strip()
        if not reason_label:
            if row.get("invalid_401"):
                reason_label = str(row.get("invalid_401_label") or "401无效").strip()
            elif self._quota_checks_enabled() and row.get("invalid_quota"):
                reason_label = "额度耗尽"
            else:
                reason_label = "已停用"
        reason_detail = str(row.get("disabled_reason_detail") or "").strip()
        if not reason_detail:
            if row.get("invalid_401"):
                reason_detail = str(row.get("invalid_401_message") or row.get("invalid_401_code") or base_error).strip()
            elif self._quota_checks_enabled() and row.get("invalid_quota"):
                reason_detail = self._usage(row) or base_error
            else:
                reason_detail = base_error
        parts = [f"原因: {reason_label}"]
        if reason_detail and reason_detail != reason_label:
            parts.append(reason_detail)
        return " | ".join([part for part in parts if part])[:240]

    def _row_from_raw(self, raw, old_row=None, reason_entry=None):
        old_row = old_row or {}
        name = str(raw.get("name") or "").strip()
        status = str(raw.get("status") or old_row.get("status") or "unknown")
        remote_enabled = not bool(raw.get("disabled"))
        remote_active = remote_enabled and str(status or "").strip().lower() == "active"
        carry_invalid_401 = bool(old_row.get("invalid_401")) and not remote_active
        row = {
            "name": name,
            "account": raw.get("account") or raw.get("email") or "",
            "auth_index": raw.get("auth_index"),
            "provider": raw.get("provider") or "",
            "type": str(self.ns["get_item_type"](raw) or ""),
            "priority": raw.get("priority") if raw.get("priority") is not None else old_row.get("priority"),
            "status": status,
            "disabled": bool(raw.get("disabled")),
            "stream_error_active": self.ns["_is_stream_error_active"](status, raw.get("status_message") or ""),
            "standby": name in self.standby,
            "invalid_401": carry_invalid_401,
            "invalid_quota": bool(old_row.get("invalid_quota")) if self._quota_checks_enabled() else False,
            "invalid_401_kind": str(old_row.get("invalid_401_kind") or "") if carry_invalid_401 else "",
            "invalid_401_label": str(old_row.get("invalid_401_label") or "") if carry_invalid_401 else "",
            "invalid_401_code": str(old_row.get("invalid_401_code") or "") if carry_invalid_401 else "",
            "invalid_401_message": str(old_row.get("invalid_401_message") or "") if carry_invalid_401 else "",
            "used_percent": old_row.get("used_percent") if self._quota_checks_enabled() else None,
            "primary_used_percent": old_row.get("primary_used_percent") if self._quota_checks_enabled() else None,
            "individual_used_percent": old_row.get("individual_used_percent") if self._quota_checks_enabled() else None,
            "primary_reset_at": old_row.get("primary_reset_at") if self._quota_checks_enabled() else None,
            "individual_reset_at": old_row.get("individual_reset_at") if self._quota_checks_enabled() else None,
            "reset_at": old_row.get("reset_at") if self._quota_checks_enabled() else None,
            "quota_source": old_row.get("quota_source") if self._quota_checks_enabled() else "",
            "check_error": "" if (remote_active and bool(old_row.get("invalid_401"))) else (old_row.get("check_error") or ""),
            "raw": raw,
            **self._blank_disabled_reason_fields(),
        }
        if row["disabled"]:
            old_reason = {
                "source": old_row.get("disabled_reason_source"),
                "reason_kind": old_row.get("disabled_reason_kind"),
                "reason_label": old_row.get("disabled_reason_label"),
                "reason_detail": old_row.get("disabled_reason_detail"),
                "reason_code": old_row.get("disabled_reason_code"),
                "reason_message": old_row.get("disabled_reason_message"),
                "last_disabled_at": old_row.get("disabled_at"),
            }
            if any(old_reason.values()):
                self._apply_disabled_reason_to_row(row, old_reason)
            if reason_entry:
                self._apply_disabled_reason_to_row(row, reason_entry)
        return row

    def _hydrate_row_quota_state_from_db(self, row, db_row=None):
        if not self._quota_checks_enabled():
            return row
        if not isinstance(row, dict):
            return row
        db_row = db_row or {}
        if not isinstance(db_row, dict):
            return row
        if row.get("invalid_401"):
            row["invalid_quota"] = False
            return row
        if not bool(db_row.get("quota_exhausted")):
            return row
        row["invalid_quota"] = True
        for key in ("used_percent", "primary_used_percent", "individual_used_percent"):
            if row.get(key) is None:
                row[key] = db_row.get(key)
        for key in ("primary_reset_at", "individual_reset_at", "reset_at"):
            if not _i(row.get(key), 0, 0, 10 ** 10):
                row[key] = db_row.get(key)
        if not str(row.get("quota_source") or "").strip():
            row["quota_source"] = str(db_row.get("quota_source") or "").strip()
        if not str(row.get("check_error") or "").strip():
            row["check_error"] = "额度耗尽"
        return row

    def _live_counts(self):
        """Return current row-level counts for embedding in progress extra."""
        with self.lock:
            inv401 = len([x for x in self.rows if x.get("invalid_401")])
            invq = len([x for x in self.rows if x.get("invalid_quota")]) if self._quota_checks_enabled() else 0
            active = len([x for x in self.rows if self._bucket(x) == "active"])
            closed = len([x for x in self.rows if self._bucket(x) == "closed"])
        return {"live_401": inv401, "live_quota": invq, "live_active": active, "live_closed": closed}

    def _review_401_entry_map(self):
        panel_id, _ = self._panel_meta()
        with REVIEW_401_LOCK:
            payload = _read_review_401_unlocked(self.review_401_path)
        out = {}
        for item in payload.get("entries") or []:
            if str(item.get("panel_id") or "").strip() != panel_id:
                continue
            name = str(item.get("name") or "").strip()
            if name:
                out[name] = dict(item)
        return out

    def _auto_401_safety_summary(self, probe_results, rt):
        results = list(probe_results or [])
        checked = len(results)
        bad = [item for item in results if item.get("invalid_401")]
        bad_count = len(bad)
        actionable_kinds = set(_normalize_reason_kind_list(
            (rt or {}).get("auto_401_actionable_reason_kinds"),
            default=DEFAULT_AUTO_401_ACTIONABLE_REASON_KINDS,
        ))
        unknown_like = [
            item for item in bad
            if _normalize_401_reason_kind(item.get("invalid_401_kind")) not in actionable_kinds
        ]
        blank_unknown = [
            item for item in unknown_like
            if not str(item.get("invalid_401_code") or "").strip()
            and not str(item.get("invalid_401_message") or "").strip()
        ]
        min_checked = int((rt or {}).get("auto_401_safety_min_checked") or DEFAULT_AUTO_401_SAFETY_MIN_CHECKED)
        bad_ratio_limit = int((rt or {}).get("auto_401_safety_bad_ratio_percent") or DEFAULT_AUTO_401_SAFETY_BAD_RATIO_PERCENT)
        unknown_ratio_limit = int((rt or {}).get("auto_401_safety_unknown_ratio_percent") or DEFAULT_AUTO_401_SAFETY_UNKNOWN_RATIO_PERCENT)
        bad_ratio = (bad_count * 100.0 / checked) if checked else 0.0
        unknown_ratio = (len(unknown_like) * 100.0 / bad_count) if bad_count else 0.0
        blocked = (
            checked >= min_checked
            and bad_count > 0
            and bad_ratio >= bad_ratio_limit
            and unknown_ratio >= unknown_ratio_limit
        )
        return {
            "blocked": bool(blocked),
            "checked": checked,
            "bad401": bad_count,
            "unknown_like": len(unknown_like),
            "blank_unknown": len(blank_unknown),
            "bad_ratio_percent": round(bad_ratio, 2),
            "unknown_ratio_percent": round(unknown_ratio, 2),
            "min_checked": min_checked,
            "bad_ratio_limit": bad_ratio_limit,
            "unknown_ratio_limit": unknown_ratio_limit,
            "message": (
                "疑似上游/网络批量误判：本轮401比例过高且主要是未分类401，已仅加入复核并保持最低优先级。"
                if blocked else ""
            ),
        }

    def _plan_auto_401_handling(self, names, rt):
        selected = _names(names)
        if not selected:
            return {"action_names": [], "review_only_names": [], "reason_counts": {}}
        actionable_kinds = set(_normalize_reason_kind_list(
            rt.get("auto_401_actionable_reason_kinds"),
            default=DEFAULT_AUTO_401_ACTIONABLE_REASON_KINDS,
        ))
        unknown_threshold = max(1, int(rt.get("auto_401_unknown_threshold") or DEFAULT_AUTO_401_UNKNOWN_THRESHOLD))
        unknown_min_age = max(0, int(rt.get("auto_401_unknown_min_age_seconds") or DEFAULT_AUTO_401_UNKNOWN_MIN_AGE_SECONDS))
        now_ts = _now_ts()
        review_map = self._review_401_entry_map()
        reason_counts = {}
        action_names = []
        review_only_names = []
        with self.lock:
            row_map = {
                str(row.get("name") or "").strip(): row
                for row in self.rows
                if str(row.get("name") or "").strip()
            }
        for name in selected:
            row = row_map.get(name) or {}
            reason_kind = _normalize_401_reason_kind(row.get("invalid_401_kind"))
            reason_counts[reason_kind] = int(reason_counts.get(reason_kind) or 0) + 1
            review_entry = review_map.get(name) or {}
            hit_count = max(1, _i(review_entry.get("hit_count"), 0, 0, 10 ** 9) + 1)
            if reason_kind in actionable_kinds:
                action_names.append(name)
            else:
                first_seen_at = _i(review_entry.get("first_seen_at"), 0, 0, 10 ** 10)
                last_seen_at = _i(review_entry.get("last_seen_at"), 0, 0, 10 ** 10)
                anchor_ts = first_seen_at or last_seen_at or now_ts
                seen_age = max(0, now_ts - anchor_ts)
                if hit_count >= unknown_threshold and seen_age >= unknown_min_age:
                    action_names.append(name)
                else:
                    review_only_names.append(name)
        return {
            "action_names": action_names,
            "review_only_names": review_only_names,
            "reason_counts": reason_counts,
        }

    def snapshot(self):
        def _public_config():
            cfg = self._runtime(False)
            pub = {"base_url": cfg["base"], "token": cfg["token"], "target_type": cfg["target_type"],
                   "provider": cfg["provider"], "workers": cfg["workers"], "quota_workers": cfg["quota_workers"],
                   "delete_workers": cfg["delete_workers"], "close_workers": cfg["close_workers"],
                   "enable_workers": cfg["enable_workers"], "timeout": cfg["timeout"], "retries": cfg["retries"],
                   "weekly_quota_threshold": cfg["weekly"], "primary_quota_threshold": cfg["primary"],
                   "chatgpt_account_id": cfg["chat_id"], "auto_check_interval_minutes": cfg["auto_intv"],
                   "auto_quota_check_interval_minutes": cfg["auto_quota_intv"],
                   "auto_401_action": cfg["auto_401"], "auto_quota_action": cfg["auto_quota"],
                   "auto_allow_closed_scan": cfg["auto_fill"], "auto_keep_active_count": cfg["auto_target"],
                   "auto_recover_quota_reset": cfg["auto_recover_quota_reset"]}
            if not self._quota_checks_enabled():
                pub["auto_quota_action"] = "mark"
                pub["auto_recover_quota_reset"] = False
            return pub

        def _status_from_db(item, key):
            text = str(item.get("status_text") or "").strip()
            if text:
                return text
            return {
                "active": "active",
                "standby": "备用",
                "closed": "已停用",
                "invalid_401": "401无效",
                "invalid_quota": "额度低层",
                "unknown": "未知",
            }.get(key, key or "未知")

        panel_id, _ = self._panel_meta()
        db_info = self._priority_row_info_map()
        with self.lock:
            memory_rows = list(self.rows)
            auto_payload = {"running": self.auto_running, "status": self.auto_status, "last_summary": dict(self.auto_last or {})}
        auto_payload["risk_guard"] = self._risk_guard_snapshot()
        rows = []
        sm = {"total": 0, "active": 0, "unknown": 0, "closed": 0, "standby": 0, "invalid_401": 0, "invalid_quota": 0}

        if memory_rows:
            sm["total"] = len(memory_rows)
            for a in memory_rows:
                k = self._bucket(a)
                if k in sm:
                    sm[k] += 1
                name = str(a.get("name") or "").strip()
                priority = db_info.get(name) or {}
                rows.append({"name": a.get("name") or "", "account": a.get("account") or "", "status_key": k,
                              "status": self._status_text(a, k), "usage": self._usage(a),
                              "error": self._error_text(a),
                              "disabled": bool(a.get("disabled")), "standby": bool(a.get("standby")),
                              "invalid_401_kind": str(a.get("invalid_401_kind") or ""),
                              "invalid_401_label": str(a.get("invalid_401_label") or ""),
                              "disabled_reason_label": str(a.get("disabled_reason_label") or ""),
                              "disabled_reason_source": str(a.get("disabled_reason_source") or ""),
                              "priority_group": str(priority.get("priority_group") or ""),
                              "priority_raw_group": str(priority.get("priority_raw_group") or priority.get("priority_group") or ""),
                              "priority_label": str(priority.get("priority_label") or "-"),
                              "priority_desired": priority.get("priority_desired"),
                              "priority_current": priority.get("priority_current"),
                              "reset_at_missing_injected": bool(priority.get("reset_at_missing_injected")),
                              "discovery_bucket": str(priority.get("discovery_bucket") or ""),
                              "discovery_injected_at": priority.get("discovery_injected_at"),
                              "discovery_cooldown_days": priority.get("discovery_cooldown_days"),
                              "discovery_cooldown_bucket": str(priority.get("discovery_cooldown_bucket") or ""),
                              "discovery_cooldown_applied": bool(priority.get("discovery_cooldown_applied")),
                              "last_priority_applied_at": priority.get("last_priority_applied_at"),
                              "quota_exhausted_tracked": bool(priority.get("quota_exhausted_tracked")),
                              "db_reset_at": priority.get("db_reset_at")})
        else:
            # Fast first paint after service restart: use local credential_state.db as a cache
            # instead of waiting for each remote CPA panel to refresh.
            db_rows = [item for item in self.credential_db.state_map(panel_id).values() if int(item.get("present_remote") or 0) == 1]
            sm["total"] = len(db_rows)
            for item in sorted(db_rows, key=lambda x: str(x.get("name") or "").lower()):
                name = str(item.get("name") or "").strip()
                if bool(item.get("invalid_401")):
                    k = "invalid_401"
                elif bool(item.get("quota_exhausted")):
                    k = "invalid_quota"
                elif bool(item.get("standby")):
                    k = "standby"
                elif bool(item.get("enabled")):
                    k = "active"
                else:
                    k = "closed"
                if k in sm:
                    sm[k] += 1
                priority = db_info.get(name) or item
                disabled_reason_label = str(item.get("disabled_reason_label") or "").strip()
                check_error = str(item.get("check_error") or "").strip()
                error_text = check_error or (f"原因: {disabled_reason_label}" if disabled_reason_label else "")
                rows.append({
                    "name": name,
                    "account": str(item.get("account") or ""),
                    "status_key": k,
                    "status": _status_from_db(item, k),
                    "usage": str(item.get("usage_text") or ""),
                    "error": error_text,
                    "disabled": not bool(item.get("enabled")),
                    "standby": bool(item.get("standby")),
                    "invalid_401_kind": str(item.get("invalid_401_kind") or ""),
                    "invalid_401_label": str(item.get("invalid_401_label") or ""),
                    "disabled_reason_label": disabled_reason_label,
                    "disabled_reason_source": str(item.get("disabled_reason_source") or ""),
                    "priority_group": str(priority.get("priority_group") or ""),
                    "priority_raw_group": str(priority.get("priority_raw_group") or priority.get("priority_group") or ""),
                    "priority_label": str(priority.get("priority_label") or _priority_group_label(priority.get("priority_group")) or "-"),
                    "priority_desired": priority.get("priority_desired"),
                    "priority_current": priority.get("priority_current"),
                    "reset_at_missing_injected": bool(priority.get("reset_at_missing_injected")),
                    "discovery_bucket": str(priority.get("discovery_bucket") or ""),
                    "discovery_injected_at": priority.get("discovery_injected_at"),
                    "discovery_cooldown_days": priority.get("discovery_cooldown_days"),
                    "discovery_cooldown_bucket": str(priority.get("discovery_cooldown_bucket") or ""),
                    "discovery_cooldown_applied": bool(priority.get("discovery_cooldown_applied")),
                    "last_priority_applied_at": priority.get("last_priority_applied_at"),
                    "quota_exhausted_tracked": bool(item.get("quota_exhausted")),
                    "db_reset_at": item.get("reset_at"),
                })
        return {"rows": rows, "summary": sm, "auto": auto_payload, "config": _public_config()}

    def _active_count(self):
        with self.lock:
            return len([x for x in self.rows if self._bucket(x) == "active"])

    # ── main operations ──────────────────────────────────────────

    def refresh(self):
        self._progress_start("refresh", 1, label="刷新账号列表")
        try:
            rt = self._runtime(True)
            self._progress_update_message("正在从管理端获取账号列表...")
            files = self.ns["fetch_auth_files"](rt["base"], rt["token"], rt["timeout"])
            reason_map = self._load_disabled_reason_map()
            panel_id, _ = self._panel_meta()
            db_map = self.credential_db.state_map(panel_id)
            stale_reason_names = []
            with self.lock:
                old = {x.get("name"): x for x in self.rows if x.get("name")}
                self._refresh_standby_for_files_locked(files)
                out = []
                for raw in files:
                    n = str(raw.get("name") or "").strip()
                    if not n:
                        continue
                    if (not raw.get("disabled")) and n in reason_map:
                        stale_reason_names.append(n)
                    row = self._row_from_raw(raw, old.get(n) or {}, reason_map.get(n))
                    self._hydrate_row_quota_state_from_db(row, db_map.get(n) or {})
                    out.append(row)
                self.rows = sorted(out, key=lambda x: (x.get("name") or "").lower())
                if not self._quota_checks_enabled():
                    self._clear_quota_state_locked()
                self._cleanup_quota_recovery_retry_locked()
            if stale_reason_names:
                self._clear_disabled_reason_entries(stale_reason_names)
                self._clear_review_401_entries(stale_reason_names)
            if not self._quota_checks_enabled():
                self._clear_quota_output()
            self._db_sync_rows(mark_missing=True)
            self.sync_priority_state()
            self._progress_tick("列表加载", True)
            self._progress_finish(f"刷新完成: 加载 {len(files)} 条")
            return {"loaded": len(files)}
        except Exception as e:
            self._progress_finish(f"刷新失败: {e}")
            raise

    def _cands(self, names=None, include_closed=False):
        wanted = set(_names(names))
        rt = self._runtime(False)
        out = []
        with self.lock:
            self._refresh_standby_from_rows_locked()
            for a in self.rows:
                if wanted and a.get("name") not in wanted:
                    continue
                if not include_closed and a.get("disabled"):
                    continue
                if a.get("standby"):
                    continue
                if rt["target_type"] and str(a.get("type") or "").lower() != rt["target_type"]:
                    continue
                if rt["provider"] and str(a.get("provider") or "").lower() != rt["provider"]:
                    continue
                r = a.get("raw") or {}
                if r.get("auth_index"):
                    out.append(r)
        return out

    def _raw_matches_target(self, raw, rt):
        item_type = str(self.ns["get_item_type"](raw) or "").lower()
        item_provider = str(raw.get("provider") or "").lower()
        if rt["target_type"] and item_type != rt["target_type"]:
            return False
        if rt["provider"] and item_provider != rt["provider"]:
            return False
        return bool(raw.get("auth_index"))

    def _collect_standby_candidates(self, files, rt, exclude_names=None):
        ex = set(exclude_names or [])
        return [raw for raw in (files or [])
                if str(raw.get("name") or "").strip() in self.standby
                and str(raw.get("name") or "").strip() not in ex
                and self._raw_matches_target(raw, rt)]

    def _collect_closed_candidates(self, files, rt, exclude_names=None):
        ex = set(exclude_names or [])
        return [raw for raw in (files or [])
                if bool(raw.get("disabled"))
                and str(raw.get("name") or "").strip() not in self.standby
                and str(raw.get("name") or "").strip() not in ex
                and self._raw_matches_target(raw, rt)]

    def _is_recoverable_by_scan(self, probe_result, quota_result):
        if not probe_result:
            return False
        if probe_result.get("status_code") != 200 or probe_result.get("invalid_401") or probe_result.get("error"):
            return False
        if not self._quota_checks_enabled():
            return True
        if not quota_result:
            return False
        if quota_result.get("status_code") != 200 or quota_result.get("invalid_quota") or quota_result.get("error"):
            return False
        return True

    def _scan_for_recovery(self, rt, candidates, need_count=None):
        if not candidates:
            return {"scanned": 0, "recoverable": [], "recoverable_all": [], "invalid_401": [], "invalid_quota": [], "errors": []}
        target = None
        if need_count is not None:
            target = max(0, int(need_count))
            if target <= 0:
                return {"scanned": 0, "recoverable": [], "recoverable_all": [], "invalid_401": [], "invalid_quota": [], "errors": []}
        quota_enabled = self._quota_checks_enabled()

        refreshed = {}
        if quota_enabled:
            try:
                for f in self.ns["refresh_quota_source"](rt["base"], rt["token"], rt["timeout"]):
                    if f.get("auth_index"):
                        refreshed[f["auth_index"]] = f
            except Exception:
                pass

        recoverable, recoverable_set, recoverable_all = [], set(), []
        invalid_401, invalid_quota, errors = set(), set(), []
        scanned = 0
        chunk_size = max(1, min(len(candidates), max(1, rt["workers"])))

        for i in range(0, len(candidates), chunk_size):
            if target is not None and len(recoverable) >= target:
                break
            chunk = candidates[i:i + chunk_size]
            if not chunk:
                continue
            probe = asyncio.run(self._probe_with_progress(
                rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                rt["workers"], rt["timeout"], rt["retries"],
                track=False,
                refresh_candidates=False,
                refreshed_by_auth_index=refreshed,
                risk_source="recoverable_scan",
                risk_protective=True,
            ))
            quota = []
            if quota_enabled:
                quota = asyncio.run(self._quota_with_progress(
                    rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                    rt["quota_workers"], rt["timeout"], rt["retries"],
                    rt["weekly"], rt["primary"],
                    track=False,
                    refresh_candidates=False,
                    refreshed_by_auth_index=refreshed,
                    risk_source="recoverable_scan_quota",
                    risk_protective=True,
                ))
            scanned += len(chunk)
            self._apply_probe(probe)
            if quota_enabled:
                self._apply_quota(quota)
            else:
                self._clear_quota_runtime_state([item.get("name") for item in chunk if item.get("name")])

            p_by, q_by = {}, {}
            for r in probe:
                k = str(r.get("auth_index") or "")
                n = str(r.get("name") or "")
                if k: p_by[f"ai:{k}"] = r
                if n: p_by[f"name:{n}"] = r
                if r.get("invalid_401") and n: invalid_401.add(n)
                if r.get("error"): errors.append(f"{n}: {r.get('error')}")
            if quota_enabled:
                for r in quota:
                    k = str(r.get("auth_index") or "")
                    n = str(r.get("name") or "")
                    if k: q_by[f"ai:{k}"] = r
                    if n: q_by[f"name:{n}"] = r
                    if r.get("invalid_quota") and n: invalid_quota.add(n)
                    if r.get("error"): errors.append(f"{n}: {r.get('error')}")

            for item in chunk:
                name = str(item.get("name") or "").strip()
                if not name:
                    continue
                ai = str(item.get("auth_index") or "").strip()
                key = f"ai:{ai}" if ai else f"name:{name}"
                p = p_by.get(key) or p_by.get(f"name:{name}")
                q = (q_by.get(key) or q_by.get(f"name:{name}")) if quota_enabled else None
                if self._is_recoverable_by_scan(p, q) and name not in recoverable_set:
                    recoverable_set.add(name)
                    recoverable_all.append(name)
                    if target is None or len(recoverable) < target:
                        recoverable.append(name)
                    if target is not None and len(recoverable) >= target:
                        break

        return {"scanned": scanned, "recoverable": recoverable, "recoverable_all": recoverable_all,
                "invalid_401": sorted(invalid_401), "invalid_quota": sorted(invalid_quota), "errors": errors}

    def _apply_probe(self, results):
        now_ts = _now_ts()
        touched_names = []
        events = []
        recovered_names = []
        invalid_401_names = []
        panel_id, _ = self._panel_meta()
        with self.lock:
            by_ai = {x.get("auth_index"): x for x in self.rows if x.get("auth_index")}
            by_n = {x.get("name"): x for x in self.rows if x.get("name")}
            for r in results:
                a = by_ai.get(r.get("auth_index")) or by_n.get(r.get("name"))
                if not a:
                    continue
                name = str(a.get("name") or r.get("name") or "").strip()
                if name:
                    touched_names.append(name)
                sc = r.get("status_code")
                a["invalid_401"] = bool(r.get("invalid_401"))
                a["invalid_401_kind"] = str(r.get("invalid_401_kind") or "")
                a["invalid_401_label"] = str(r.get("invalid_401_label") or "")
                a["invalid_401_code"] = str(r.get("invalid_401_code") or "")
                a["invalid_401_message"] = str(r.get("invalid_401_message") or "")
                if a["invalid_401"]:
                    a["invalid_quota"] = False
                    detail = a["invalid_401_message"] or a["invalid_401_code"]
                    a["check_error"] = f"{a['invalid_401_label']}: {detail}" if detail else (a["invalid_401_label"] or "401无效")
                else:
                    a["check_error"] = r.get("error") or ""
                    if name and sc == 200:
                        recovered_names.append(name)
                if sc == 200:
                    a["status"] = "active"
                elif sc in (401, 429, 403, 500):
                    a["status"] = "error"
                if a["invalid_401"] and name:
                    invalid_401_names.append(name)
                    events.append(
                        {
                            "panel_id": panel_id,
                            "name": name,
                            "event_type": "invalid_401_detected",
                            "event_source": "probe",
                            "status_key": "invalid_401",
                            "payload": {
                                "status_code": sc,
                                "reason_kind": a["invalid_401_kind"],
                                "reason_label": a["invalid_401_label"],
                                "reason_code": a["invalid_401_code"],
                                "reason_message": a["invalid_401_message"],
                            },
                            "created_at": now_ts,
                        }
                    )
        if touched_names:
            self._db_sync_rows(names=touched_names, last_401_check_at=now_ts)
            self.sync_priority_state(touched_names)
        if invalid_401_names:
            invalid_401_names = _names(invalid_401_names)
            self._record_401_review_entries(invalid_401_names, source="auto_401_mark", status_code=401)
            self._apply_invalid_401_priority_silent(invalid_401_names, source="probe_401_low_priority")
        if recovered_names:
            # 不能因为一次探测 200 就马上移出 review_401。
            # 上游会话/refresh token 失效时，CPA 可能短暂显示可用，过早恢复高优先级会再次打到 401。
            self._mark_review_401_observing(
                sorted(set(recovered_names)),
                source="probe_recovered",
                status_code=200,
                message="探测返回200，保持低优先级观察",
            )
        if events:
            self._db_append_events(events)

    def _apply_quota(self, results):
        if not self._quota_checks_enabled():
            self._clear_quota_runtime_state([r.get("name") for r in (results or []) if r.get("name")])
            return
        now_ts = _now_ts()
        touched_names = []
        events = []
        panel_id, _ = self._panel_meta()
        with self.lock:
            by_ai = {x.get("auth_index"): x for x in self.rows if x.get("auth_index")}
            by_n = {x.get("name"): x for x in self.rows if x.get("name")}
            for r in results:
                a = by_ai.get(r.get("auth_index")) or by_n.get(r.get("name"))
                if not a:
                    continue
                name = str(a.get("name") or r.get("name") or "").strip()
                if name:
                    touched_names.append(name)
                a["invalid_quota"] = bool(r.get("invalid_quota")) and not bool(a.get("invalid_401"))
                a["used_percent"] = r.get("used_percent")
                a["primary_used_percent"] = r.get("primary_used_percent")
                a["individual_used_percent"] = r.get("individual_used_percent")
                a["primary_reset_at"] = r.get("primary_reset_at")
                a["individual_reset_at"] = r.get("individual_reset_at")
                a["reset_at"] = r.get("reset_at")
                a["quota_source"] = r.get("quota_source")
                if r.get("error"):
                    a["check_error"] = r.get("error")
                elif a["invalid_quota"]:
                    a["check_error"] = "额度耗尽"
                else:
                    a["check_error"] = ""
                if a["invalid_quota"] and name:
                    events.append(
                        {
                            "panel_id": panel_id,
                            "name": name,
                            "event_type": "quota_exhausted_detected",
                            "event_source": "quota_check",
                            "status_key": "invalid_quota",
                            "payload": {
                                "status_code": r.get("status_code"),
                                "used_percent": r.get("used_percent"),
                                "primary_used_percent": r.get("primary_used_percent"),
                                "individual_used_percent": r.get("individual_used_percent"),
                                "primary_reset_at": r.get("primary_reset_at"),
                                "individual_reset_at": r.get("individual_reset_at"),
                                "quota_source": r.get("quota_source"),
                                "reset_at": r.get("reset_at"),
                                "error": r.get("error"),
                            },
                            "created_at": now_ts,
                        }
                    )
            self._cleanup_quota_recovery_retry_locked()
        if touched_names:
            self._db_sync_rows(names=touched_names, last_quota_check_at=now_ts)
            self.sync_priority_state(touched_names)
        if events:
            self._db_append_events(events)

    def check401(self, names=None):
        if not self.rows:
            self.refresh()
        rt = self._runtime(True)
        c = self._cands(names, include_closed=False)
        if not c:
            return {"checked": 0, "invalid_401": 0}
        self._progress_start("check_401", len(c), label="检测401无效", extra={"invalid_401": 0, **self._live_counts()})
        try:
            ret = []
            canary_meta = {}
            canary_size = self._risk_guard_canary_size(c, source="manual_check_401")
            if canary_size > 0:
                canary = c[:canary_size]
                self._progress_update_message(f"Risk Guard canary：先检测 {len(canary)} 个账号...")
                first = asyncio.run(self._probe_with_progress(rt["base"], rt["token"], canary, rt["ua"], rt["chat_id"],
                                                              rt["workers"], rt["timeout"], rt["retries"], track=True,
                                                              risk_source="manual_check_401_canary"))
                ret.extend(first)
                self._apply_probe(first)
                canary_meta = self._risk_guard_canary_assess("manual_check_401_canary", first)
                if canary_meta.get("aborted"):
                    self._progress_update_message("Risk Guard canary 异常比例偏高，已停止本轮 401 检测")
                else:
                    rest = c[canary_size:]
                    if rest:
                        self._progress_update_message(f"401检测中...（剩余 {len(rest)} 个）")
                        more = asyncio.run(self._probe_with_progress(rt["base"], rt["token"], rest, rt["ua"], rt["chat_id"],
                                                                     rt["workers"], rt["timeout"], rt["retries"], track=True,
                                                                     risk_source="manual_check_401"))
                        ret.extend(more)
                        self._apply_probe(more)
            else:
                ret = asyncio.run(self._probe_with_progress(rt["base"], rt["token"], c, rt["ua"], rt["chat_id"],
                                                            rt["workers"], rt["timeout"], rt["retries"], track=True,
                                                            risk_source="manual_check_401"))
                self._apply_probe(ret)
            if not self._quota_checks_enabled():
                self._clear_quota_runtime_state()
                self._clear_quota_output()
            self._progress_set_extra(**self._live_counts())
            bad = [x for x in ret if x.get("invalid_401")]
            self.ns["write_json_file"](self._out_path(self.conf.get("output") or self.ns["DEFAULT_OUTPUT"]), bad)
            canary_tail = (
                f"；Risk Guard canary 已中止 bad={canary_meta.get('bad')}/{canary_meta.get('checked')}"
                if canary_meta.get("aborted") else ""
            )
            self._progress_finish(f"401检测完成: 检测={len(ret)} 无效={len(bad)}{canary_tail}")
            return {"checked": len(ret), "invalid_401": len(bad), "risk_guard_canary": dict(canary_meta or {})}
        except Exception as e:
            self._progress_finish(f"401检测失败: {e}")
            raise

    def check_quota(self, names=None):
        if not self.rows:
            self.refresh()
        rt = self._runtime(True)
        c = self._cands(names, include_closed=False)
        if not c:
            return {"checked": 0, "invalid_quota": 0, "quota_disabled": False, "message": "额度检测完成: 检测=0 耗尽=0"}
        self._progress_start("check_quota", len(c), label="检测额度", extra={"invalid_quota": 0, **self._live_counts()})
        try:
            ret = []
            canary_meta = {}
            canary_size = self._risk_guard_canary_size(c, source="manual_check_quota")
            if canary_size > 0:
                canary = c[:canary_size]
                self._progress_update_message(f"Risk Guard canary：先检测 {len(canary)} 个账号额度...")
                first = asyncio.run(
                    self._quota_with_progress(
                        rt["base"],
                        rt["token"],
                        canary,
                        rt["ua"],
                        rt["chat_id"],
                        rt["quota_workers"],
                        rt["timeout"],
                        rt["retries"],
                        rt["weekly"],
                        rt["primary"],
                        track=True,
                        risk_source="manual_check_quota_canary",
                    )
                )
                ret.extend(first)
                self._apply_quota(first)
                canary_meta = self._risk_guard_canary_assess("manual_check_quota_canary", first)
                if canary_meta.get("aborted"):
                    self._progress_update_message("Risk Guard canary 异常比例偏高，已停止本轮额度检测")
                else:
                    rest = c[canary_size:]
                    if rest:
                        self._progress_update_message(f"额度检测中...（剩余 {len(rest)} 个）")
                        more = asyncio.run(
                            self._quota_with_progress(
                                rt["base"],
                                rt["token"],
                                rest,
                                rt["ua"],
                                rt["chat_id"],
                                rt["quota_workers"],
                                rt["timeout"],
                                rt["retries"],
                                rt["weekly"],
                                rt["primary"],
                                track=True,
                                risk_source="manual_check_quota",
                            )
                        )
                        ret.extend(more)
                        self._apply_quota(more)
            else:
                self._progress_update_message("正在执行额度检测...")
                ret = asyncio.run(
                    self._quota_with_progress(
                        rt["base"],
                        rt["token"],
                        c,
                        rt["ua"],
                        rt["chat_id"],
                        rt["quota_workers"],
                        rt["timeout"],
                        rt["retries"],
                        rt["weekly"],
                        rt["primary"],
                        track=True,
                        risk_source="manual_check_quota",
                    )
                )
                self._apply_quota(ret)
            if not canary_meta.get("aborted"):
                self._mark_quota_check_run()
            self._progress_set_extra(**self._live_counts())
            bad = [x for x in ret if x.get("invalid_quota")]
            self.ns["write_json_file"](self._out_path(self.conf.get("quota_output") or self.ns["DEFAULT_QUOTA_OUTPUT"]), bad)
            message = f"额度检测完成: 检测={len(ret)} 耗尽={len(bad)}"
            if canary_meta.get("aborted"):
                message += f"；Risk Guard canary 已中止 bad={canary_meta.get('bad')}/{canary_meta.get('checked')}"
            self._progress_finish(message)
            return {"checked": len(ret), "invalid_quota": len(bad), "quota_disabled": False, "message": message, "risk_guard_canary": dict(canary_meta or {})}
        except Exception as e:
            self._progress_finish(f"额度检测失败: {e}")
            raise

    def check_all(self, names=None):
        if not self.rows:
            self.refresh()
        rt = self._runtime(True)
        c = self._cands(names, include_closed=False)
        if not c:
            return {"checked": 0, "invalid_401": 0, "invalid_quota": 0}

        self._progress_start("check_all", len(c), label="检测401无效",
                              phase="401检测", phase_index=1, phase_total=1,
                              extra={"invalid_401": 0, "invalid_quota": 0, **self._live_counts()})
        try:
            result = self._check_all_for_auto(names, rt, force_quota=True, mark_quota_run=True)
            self._progress_set_extra(**self._live_counts())
            canary = dict(result.get("risk_guard_canary") or {})
            canary_tail = (
                f"；Risk Guard canary 已中止 bad={canary.get('bad')}/{canary.get('checked')}"
                if canary.get("aborted") else ""
            )
            self._progress_finish(
                f"联合检测完成: 检测={result.get('checked', 0)} 401={result.get('invalid_401', 0)} "
                f"额度={result.get('invalid_quota', 0)}{canary_tail}"
            )
            result["quota_disabled"] = False
            return result
        except Exception as e:
            self._progress_finish(f"联合检测失败: {e}")
            raise

    def close(self, names, track_progress=False, reason_source="manual_close"):
        n = _names(names)
        if not n:
            return {"selected": 0, "success": 0, "failed": 0, "ok_names": []}
        rt = self._runtime(True)
        if track_progress:
            self._progress_start("close", len(n), label="关闭账号")
        try:
            ret = asyncio.run(self._set_disabled_with_progress(rt["base"], rt["token"], n, True,
                                                                rt["close_workers"], rt["timeout"], track=bool(track_progress)))
        except Exception as e:
            if track_progress:
                self._progress_finish(f"关闭失败: {e}")
            raise
        ok = {x.get("name") for x in ret if x.get("updated")}
        with self.lock:
            for a in self.rows:
                if a.get("name") in ok:
                    a["disabled"] = True
            self._cleanup_quota_recovery_retry_locked()
        ok_names = sorted(x for x in ok if x)
        if ok_names:
            self._record_disabled_reasons(ok_names, source=reason_source)
            self._db_sync_rows(names=ok_names)
        if track_progress:
            self._progress_finish(f"关闭完成: 成功={len(ok)} 失败={len(n) - len(ok)}")
        self._log(
            f"关闭账号: selected={len(n)} success={len(ok)} failed={len(n) - len(ok)} "
            f"source={reason_source} names={self._names_preview(ok_names)}"
        )
        return {"selected": len(n), "success": len(ok), "failed": len(n) - len(ok), "ok_names": ok_names}

    def recover(self, names, drop_standby=False, clear_review_401=True):
        n = _names(names)
        if not n:
            return {"selected": 0, "success": 0, "failed": 0, "ok_names": []}
        rt = self._runtime(True)
        ret = asyncio.run(self.ns["enable_names"](rt["base"], rt["token"], n, rt["enable_workers"], rt["timeout"]))
        ok = {x.get("name") for x in ret if x.get("updated")}
        with self.lock:
            if drop_standby:
                self._refresh_standby_from_rows_locked()
            for a in self.rows:
                if a.get("name") in ok:
                    a["disabled"] = False
                    a["invalid_quota"] = False
                    self._clear_disabled_reason_fields(a)
            if drop_standby and ok:
                for name in ok:
                    self.standby.discard(name)
                for a in self.rows:
                    if a.get("name") in ok:
                        a["standby"] = False
            self._clear_quota_recovery_retry_locked(ok)
            self._cleanup_quota_recovery_retry_locked()
        if ok and clear_review_401:
            self._clear_disabled_reason_entries(sorted(ok))
            self._clear_review_401_entries(sorted(ok))
        elif ok:
            self._clear_disabled_reason_entries(sorted(ok))
        if drop_standby and ok:
            self._save_standby()
        ok_names = sorted(x for x in ok if x)
        if ok_names:
            self._db_sync_rows(names=ok_names)
        self._log(f"开启账号: selected={len(n)} success={len(ok)} failed={len(n) - len(ok)} names={self._names_preview(ok_names)}")
        return {"selected": len(n), "success": len(ok), "failed": len(n) - len(ok), "ok_names": ok_names}

    def add_standby(self, names):
        n = _names(names)
        add = 0
        with self.lock:
            self._refresh_standby_from_rows_locked()
            for x in n:
                if x not in self.standby:
                    self.standby.add(x)
                    add += 1
            for a in self.rows:
                a["standby"] = a.get("name") in self.standby
            self._cleanup_quota_recovery_retry_locked()
        self._save_standby()
        if n:
            self._db_sync_rows(names=n)
        self._log(f"加入备用池: selected={len(n)} added={add} names={self._names_preview(n)}")
        return {"selected": len(n), "added": add}

    def rm_standby(self, names):
        n = _names(names)
        rm = 0
        with self.lock:
            self._refresh_standby_from_rows_locked()
            for x in n:
                if x in self.standby:
                    self.standby.remove(x)
                    rm += 1
            for a in self.rows:
                a["standby"] = a.get("name") in self.standby
            self._cleanup_quota_recovery_retry_locked()
        self._save_standby()
        if n:
            self._db_sync_rows(names=n)
        return {"selected": len(n), "removed": rm}

    def promote_standby(self, names):
        selected = _names(names)
        if not selected:
            return {"selected": 0, "scanned": 0, "recoverable": 0, "enabled": 0, "moved_401": 0, "moved_closed": 0, "skipped_by_target": 0}
        self._progress_start("promote_standby", len(selected), label="备用转活跃", extra=self._live_counts())
        try:
            rt = self._runtime(True)
            self._progress_update_message("正在获取账号列表...")
            files = self.ns["fetch_auth_files"](rt["base"], rt["token"], rt["timeout"])
            with self.lock:
                self._refresh_standby_for_files_locked(files)
            candidates = [x for x in self._collect_standby_candidates(files, rt) if str(x.get("name") or "").strip() in set(selected)]
            if not candidates:
                self._progress_finish("备用转活跃: 无匹配候选")
                return {"selected": len(selected), "scanned": 0, "recoverable": 0, "enabled": 0, "moved_401": 0, "moved_closed": 0, "skipped_by_target": 0}

            target = int(rt.get("auto_target") or 0)
            need_count = None if target <= 0 else max(0, target - self._active_count())
            self._progress_update_message("正在扫描备用账号...")
            scan = self._scan_for_recovery(rt, candidates, need_count=need_count)
            recoverable_names = list(scan.get("recoverable") or [])
            enabled_set = set()
            if recoverable_names:
                self._progress_update_message(f"正在开启 {len(recoverable_names)} 个账号...")
                enabled_set = set(self.recover(recoverable_names, drop_standby=True, clear_review_401=False).get("ok_names") or [])

            inv401 = set(scan.get("invalid_401") or [])
            invq = set(scan.get("invalid_quota") or [])
            moved_401 = moved_closed = 0
            selected_set = set(selected)
            with self.lock:
                for row in self.rows:
                    name = str(row.get("name") or "").strip()
                    if name not in selected_set:
                        continue
                    row["standby"] = True
                    self.standby.add(name)
                    if name in inv401:
                        moved_401 += 1; row["standby"] = False; self.standby.discard(name); row["disabled"] = False; row["invalid_401"] = True; continue
                    if name in invq:
                        moved_closed += 1; row["standby"] = False; self.standby.discard(name); row["disabled"] = True; row["invalid_quota"] = True; continue
                    if name in enabled_set:
                        row["standby"] = False; self.standby.discard(name); row["disabled"] = False
                    else:
                        row["disabled"] = True
                self._cleanup_quota_recovery_retry_locked()
            self._save_standby()
            self._db_sync_rows(names=selected)
            skipped = max(0, len(scan.get("recoverable_all") or []) - len(recoverable_names))
            self._progress_set_extra(**self._live_counts())
            self._progress_finish(f"备用转活跃完成: 开启={len(enabled_set)} 401={moved_401} 已关闭={moved_closed}")
            return {"selected": len(selected), "scanned": int(scan.get("scanned") or 0),
                    "recoverable": len(scan.get("recoverable_all") or []), "enabled": len(enabled_set),
                    "moved_401": moved_401, "moved_closed": moved_closed, "skipped_by_target": skipped,
                    "error_count": len(scan.get("errors") or [])}
        except Exception as e:
            self._progress_finish(f"备用转活跃失败: {e}")
            raise

    def recover_closed_accounts(self, names=None):
        self._progress_start("recover_closed", 0, label="恢复已关闭", extra=self._live_counts())
        try:
            rt = self._runtime(True)
            selected = set(_names(names))
            self._progress_update_message("正在获取账号列表...")
            files = self.ns["fetch_auth_files"](rt["base"], rt["token"], rt["timeout"])
            with self.lock:
                self._refresh_standby_for_files_locked(files)
            closed = self._collect_closed_candidates(files, rt)
            if selected:
                closed = [x for x in closed if str(x.get("name") or "").strip() in selected]
            if not closed:
                self._progress_finish("恢复已关闭: 无候选")
                return {"candidates": 0, "scanned": 0, "recoverable": 0, "enabled": 0, "to_standby": 0, "skipped_by_target": 0}

            self._progress_update_total(len(closed))
            target = int(rt.get("auto_target") or 0)
            need_count = None if target <= 0 else max(0, target - self._active_count())
            if target > 0 and need_count <= 0:
                self._progress_finish("恢复已关闭: 活跃目标已满")
                return {"candidates": len(closed), "scanned": 0, "recoverable": 0, "enabled": 0, "to_standby": 0, "skipped_by_target": 0}

            self._progress_update_message(f"正在扫描 {len(closed)} 个已关闭账号...")
            scan = self._scan_for_recovery(rt, closed, need_count=need_count)
            names_to_enable = list(scan.get("recoverable") or [])
            enabled_set = set()
            if names_to_enable:
                self._progress_update_message(f"正在开启 {len(names_to_enable)} 个账号...")
                enabled_set = set(self.recover(names_to_enable, drop_standby=True, clear_review_401=False).get("ok_names") or [])

            recoverable_all = set(scan.get("recoverable_all") or [])
            to_standby = sorted(recoverable_all - set(names_to_enable))
            standby_moved = 0
            if to_standby:
                closed_ok = set(self.close(to_standby).get("ok_names") or [])
                if closed_ok:
                    self.add_standby(sorted(closed_ok))
                    standby_moved = len(closed_ok)
            with self.lock:
                self._cleanup_quota_recovery_retry_locked()

            self._progress_set_extra(**self._live_counts())
            self._progress_finish(f"恢复已关闭完成: 开启={len(enabled_set)} 转备用={standby_moved}")
            return {"candidates": len(closed), "scanned": int(scan.get("scanned") or 0),
                    "recoverable": len(recoverable_all), "enabled": len(enabled_set),
                    "to_standby": standby_moved, "skipped_by_target": max(0, len(recoverable_all) - len(names_to_enable)),
                    "error_count": len(scan.get("errors") or [])}
        except Exception as e:
            self._progress_finish(f"恢复已关闭失败: {e}")
            raise

    def auto_recover_quota_reset_accounts(self, names=None, now_ts=None):
        rt = self._runtime(False)
        if not self._auto_quota_reset_enabled(rt):
            return {"enabled": False, "due": 0, "candidates": 0, "scanned": 0, "recoverable": 0, "enabled_count": 0, "to_standby": 0, "skipped_by_target": 0, "retry_deferred": 0, "error_count": 0}
        due_names = _names(names)
        if not due_names:
            due_names = list(self.quota_reset_recovery_plan(now_ts).get("due_names") or [])
        if not due_names:
            return {"enabled": True, "due": 0, "candidates": 0, "scanned": 0, "recoverable": 0, "enabled_count": 0, "to_standby": 0, "skipped_by_target": 0, "retry_deferred": 0, "error_count": 0}

        try:
            result = self.quota_recheck_due(limit=max(len(due_names), 1))
        except Exception:
            with self.lock:
                self._set_quota_recovery_retry_locked(due_names, _now_ts() + AUTO_QUOTA_RESET_RETRY_SECONDS)
            raise

        due_set = set(due_names)
        retry_names = []
        with self.lock:
            for row in self.rows:
                name = str(row.get("name") or "").strip()
                if name in due_set and row.get("invalid_quota") and not row.get("invalid_401"):
                    retry_names.append(name)
            self._clear_quota_recovery_retry_locked(due_set - set(retry_names))
            self._set_quota_recovery_retry_locked(retry_names, _now_ts() + AUTO_QUOTA_RESET_RETRY_SECONDS)
            self._cleanup_quota_recovery_retry_locked()

        summary = {
            "enabled": True,
            "due": len(due_names),
            "candidates": int(result.get("selected") or 0),
            "scanned": int(result.get("checked") or result.get("scanned") or 0),
            "recoverable": int(result.get("recovered") or 0),
            "enabled_count": int(result.get("recovered") or 0),
            "to_standby": 0,
            "skipped_by_target": 0,
            "retry_deferred": len(retry_names),
            "error_count": int(result.get("error_count") or len(result.get("errors") or [])),
        }
        self._log(
            "自动恢复额度耗尽账号: "
            f"due={summary['due']} candidates={summary['candidates']} scanned={summary['scanned']} "
            f"enabled={summary['enabled_count']} to_standby={summary['to_standby']} "
            f"retry_deferred={summary['retry_deferred']} skipped_by_target={summary['skipped_by_target']}"
        )
        return summary

    def delete(self, names):
        n = _names(names)
        if not n:
            return {"selected": 0, "success": 0, "failed": 0}
        rt = self._runtime(True)
        self._progress_start("delete", len(n), label="永久删除")
        try:
            ret = asyncio.run(self._delete_with_progress(rt["base"], rt["token"], n, rt["delete_workers"], rt["timeout"], track=True))
            ok = {x.get("name") for x in ret if x.get("deleted")}
            with self.lock:
                self._refresh_standby_from_rows_locked()
                self.rows = [x for x in self.rows if x.get("name") not in ok]
                self.standby = {x for x in self.standby if x not in ok}
                self._clear_quota_recovery_retry_locked(ok)
                self._cleanup_quota_recovery_retry_locked()
            self._save_standby()
            if ok:
                self._clear_disabled_reason_entries(sorted(ok))
                self._clear_review_401_entries(sorted(ok))
                self._db_sync_rows(mark_missing=True)
            self._record_delete_event("manual_delete", len(ok))
            self._progress_finish(f"删除完成: 成功={len(ok)} 失败={len(n) - len(ok)}")
            self._log(f"删除账号: selected={len(n)} success={len(ok)} failed={len(n) - len(ok)}")
            return {"selected": len(n), "success": len(ok), "failed": len(n) - len(ok)}
        except Exception as e:
            self._progress_finish(f"删除失败: {e}")
            raise

    def _apply_quota_priority_silent(self, names, source="quota_priority_sync"):
        selected = _names(names)
        if selected:
            self.sync_priority_state(selected)
        result = self._apply_priority_to_names(selected, source=source, bypass_rate_limit=True) if selected else {"updated": 0, "rate_limited": 0, "ok_names": [], "errors": []}
        repair_result = self._repair_quota_priority_drift(
            limit=max(len(selected), 200),
            exclude_names=selected,
            source=f"{source}_repair",
        )
        ok_names = list(result.get("ok_names") or []) + list(repair_result.get("ok_names") or [])
        if ok_names:
            self._db_append_events(
                [
                    {
                        "panel_id": self._panel_meta()[0],
                        "name": name,
                        "event_type": "quota_priority_demoted",
                        "event_source": source,
                        "status_key": "invalid_quota",
                        "payload": {"priority_group": "quota_exhausted"},
                        "created_at": _now_ts(),
                    }
                    for name in ok_names
                ]
            )
        return int(result.get("updated") or 0) + int(repair_result.get("updated") or 0)

    def _apply_invalid_401_priority_silent(self, names, source="invalid_401_low_priority"):
        selected = _names(names)
        if not selected:
            return 0
        self.sync_priority_state(selected)
        result = self._apply_priority_to_names(selected, source=source, bypass_rate_limit=True)
        return int(result.get("updated") or 0)

    # ── auto patrol ──────────────────────────────────────────────

    def _auto_once(self):
        rt = self._runtime(True)
        quota_schedule = self._quota_check_schedule(rt)
        quota_due = bool(quota_schedule.get("due"))

        c = self._cands(None, include_closed=False)
        est_total = len(c) + 5
        self._progress_start("auto_patrol", est_total, label="自动巡检",
                              phase="401+额度检测" if quota_due else "401检测", phase_index=1, phase_total=2,
                              extra={"invalid_401": 0, "invalid_quota": 0,
                                     "handled_401": 0, "handled_quota": 0,
                                     **self._live_counts()})

        try:
            self._progress_update_phase("401+额度检测" if quota_due else "401检测", 1, 2)
            self._progress_update_message(
                "正在执行401检测，并按日频执行额度检测..." if quota_due else "正在执行401检测；额度检测本轮跳过（日频限制）..."
            )
            s = self._check_all_for_auto(None, rt, force_quota=False, mark_quota_run=True)

            with self.lock:
                bad401 = [x.get("name") for x in self.rows if x.get("invalid_401") and not x.get("disabled")]
                badq = [x.get("name") for x in self.rows if x.get("invalid_quota") and not x.get("invalid_401") and not x.get("disabled")] if s.get("quota_ran") else []
            auto_401_safety = dict(s.get("auto_401_safety") or {})
            if auto_401_safety.get("blocked"):
                auto_401_plan = {"action_names": [], "review_only_names": list(bad401), "reason_counts": {}}
                action_401 = []
                review_only_401 = list(bad401)
                review_mark_401 = list(bad401)
            else:
                auto_401_plan = self._plan_auto_401_handling(bad401, rt)
                action_401 = list(auto_401_plan.get("action_names") or [])
                review_only_401 = list(auto_401_plan.get("review_only_names") or [])
                review_mark_401 = list(bad401) if rt["auto_401"] == "mark" else review_only_401
            if review_mark_401:
                self._record_401_review_entries(review_mark_401, source="auto_401_mark", status_code=401)
            self._progress_set_extra(**self._live_counts(), invalid_401=len(bad401), invalid_quota=len(badq))

            self._progress_update_phase("处理异常账号", 2, 2)
            h401 = hq = 0
            if bad401:
                self._progress_update_message(f"正在保持 {len(bad401)} 个401账号启用，并下调到最低优先级...")
                h401 = self._apply_invalid_401_priority_silent(bad401, source="auto_401_keep_enabled_low_priority")
            if s.get("quota_ran") and badq:
                quota_mode = str(rt.get("auto_quota") or "mark").strip().lower()
                if quota_mode == "close":
                    self._progress_update_message(f"正在关闭 {len(badq)} 个额度耗尽账号...")
                elif quota_mode == "delete":
                    self._progress_update_message(f"正在处理 {len(badq)} 个额度耗尽账号（删除/标记）...")
                else:
                    self._progress_update_message(f"正在下调 {len(badq)} 个额度耗尽账号的优先级...")
                quota_action_result = self._apply_quota_action_silent(
                    s.get("invalid_quota_names") or badq,
                    rt,
                    source="auto_quota_priority",
                    limit_only_names=s.get("invalid_quota_limit_only_names") or [],
                )
                hq = int(quota_action_result.get("handled_total") or 0)
            self._progress_set_extra(handled_401=h401, handled_quota=hq, **self._live_counts())

            result = {
                "scan": s, "handled_401": h401, "handled_quota": hq,
                "target_active": 0, "overflow_total": 0, "overflow_closed": 0,
                "refill_need": 0,
                "standby_scanned": 0, "standby_recoverable": 0, "standby_enabled": 0,
                "closed_scanned": 0, "closed_recoverable": 0, "closed_enabled": 0,
                "closed_overflow_to_standby": 0,
                "refill_error_count": 0,
                "quota_schedule": quota_schedule,
            }
            try:
                rescue = self.rescue_401_queue(track_progress=True)
            except Exception as rescue_exc:
                rescue = {"enabled": False, "error": str(rescue_exc)}
                self._log(f"401救援失败: {rescue_exc}")
            result["rescue_401"] = rescue
            quota_tail = (
                f"额度={s.get('invalid_quota', 0)} 处理额度={hq}"
                if s.get("quota_ran")
                else f"额度本轮跳过，下次最早 {_rst(s.get('quota_next_ts')) or '24小时后'}"
            )
            review_tail = f" 待复核401={len(review_mark_401)}" if review_mark_401 else ""
            rescue_tail = ""
            if rescue.get("enabled") is False:
                rescue_tail = " 401救援失败"
            elif rescue.get("candidates"):
                rescue_tail = f" 401救援恢复={rescue.get('recovered', 0)} 暂留={rescue.get('retry_later', 0)}"
            canary = dict(s.get("risk_guard_canary") or {})
            canary_tail = (
                f" RiskGuardCanary中止 bad={canary.get('bad')}/{canary.get('checked')}"
                if canary.get("aborted") else ""
            )
            self._progress_finish(
                f"自动巡检完成: 检测={s.get('checked', 0)} 401={s.get('invalid_401', 0)} "
                f"{quota_tail} 处理401={h401}{review_tail}{rescue_tail}"
                f"{canary_tail}"
                + ("；触发401防爆，仅加入复核/低优先级" if auto_401_safety.get("blocked") else "")
            )
            self._log(
                "自动巡检完成: "
                f"checked={s.get('checked', 0)} bad401={s.get('invalid_401', 0)} bad_quota={s.get('invalid_quota', 0)} "
                f"quota_ran={'yes' if s.get('quota_ran') else 'no'} "
                f"handled401={h401} review401={len(review_mark_401)} handled_quota={hq} "
                f"rescue_recovered={rescue.get('recovered', 0)} rescue_archived={rescue.get('archived', 0)} | "
                + (
                    f"risk_canary_aborted=yes bad={canary.get('bad')}/{canary.get('checked')} | "
                    if canary.get("aborted") else ""
                )
                + (
                    f"safety_blocked=yes bad_ratio={auto_401_safety.get('bad_ratio_percent')} "
                    f"unknown_ratio={auto_401_safety.get('unknown_ratio_percent')} | "
                    if auto_401_safety.get("blocked") else ""
                )
                + self._status_summary_text()
            )
            return result
        except Exception as e:
            self._progress_finish(f"自动巡检失败: {e}")
            raise

    def _auto_401_once(self):
        rt = self._runtime(True)
        c = self._cands(None, include_closed=False)
        est_total = len(c) + 3
        self._progress_start(
            "auto_check_401",
            est_total,
            label="自动401检测",
            phase="401检测",
            phase_index=1,
            phase_total=2,
            extra={"invalid_401": 0, "handled_401": 0, **self._live_counts()},
        )

        try:
            self._progress_update_phase("401检测", 1, 2)
            self._progress_update_message("正在执行自动401检测...")
            s = self._check_all_for_auto(None, rt, force_quota=False, mark_quota_run=False)

            with self.lock:
                bad401 = [x.get("name") for x in self.rows if x.get("invalid_401") and not x.get("disabled")]
            auto_401_safety = dict(s.get("auto_401_safety") or {})
            if auto_401_safety.get("blocked"):
                auto_401_plan = {"action_names": [], "review_only_names": list(bad401), "reason_counts": {}}
                action_401 = []
                review_only_401 = list(bad401)
                review_mark_401 = list(bad401)
            else:
                auto_401_plan = self._plan_auto_401_handling(bad401, rt)
                action_401 = list(auto_401_plan.get("action_names") or [])
                review_only_401 = list(auto_401_plan.get("review_only_names") or [])
                review_mark_401 = list(bad401) if rt["auto_401"] == "mark" else review_only_401
            if review_mark_401:
                self._record_401_review_entries(review_mark_401, source="auto_401_mark", status_code=401)
            self._progress_set_extra(**self._live_counts(), invalid_401=len(bad401))

            self._progress_update_phase("处理401账号", 2, 2)
            h401 = 0
            if bad401:
                self._progress_update_message(f"正在保持 {len(bad401)} 个401账号启用，并下调到最低优先级...")
                h401 = self._apply_invalid_401_priority_silent(bad401, source="auto_401_keep_enabled_low_priority")
            self._progress_set_extra(handled_401=h401, **self._live_counts())

            result = {"scan": s, "handled_401": h401}
            canary = dict(s.get("risk_guard_canary") or {})
            canary_tail = (
                f" RiskGuardCanary中止 bad={canary.get('bad')}/{canary.get('checked')}"
                if canary.get("aborted") else ""
            )
            self._progress_finish(
                f"自动401检测完成: 检测={s.get('checked', 0)} 401={s.get('invalid_401', 0)} "
                f"处理401={h401}" + (f" 待复核401={len(review_mark_401)}" if review_mark_401 else "")
                + canary_tail
                + ("；触发401防爆，仅加入复核/低优先级" if auto_401_safety.get("blocked") else "")
            )
            self._log(
                "自动401检测完成: "
                f"checked={s.get('checked', 0)} bad401={s.get('invalid_401', 0)} "
                f"handled401={h401} review401={len(review_mark_401)} | "
                + (
                    f"risk_canary_aborted=yes bad={canary.get('bad')}/{canary.get('checked')} | "
                    if canary.get("aborted") else ""
                )
                + (
                    f"safety_blocked=yes bad_ratio={auto_401_safety.get('bad_ratio_percent')} "
                    f"unknown_ratio={auto_401_safety.get('unknown_ratio_percent')} | "
                    if auto_401_safety.get("blocked") else ""
                )
                + self._status_summary_text()
            )
            return result
        except Exception as e:
            self._progress_finish(f"自动401检测失败: {e}")
            raise

    def _check_all_for_auto(self, names, rt, force_quota=False, mark_quota_run=False):
        """联合检测内部版本，复用进度追踪（不重新创建进度条）。"""
        if not self.rows:
            files = self.ns["fetch_auth_files"](rt["base"], rt["token"], rt["timeout"])
            reason_map = self._load_disabled_reason_map()
            stale_reason_names = []
            with self.lock:
                old = {x.get("name"): x for x in self.rows if x.get("name")}
                self._refresh_standby_for_files_locked(files)
                out = []
                for raw in files:
                    n = str(raw.get("name") or "").strip()
                    if not n:
                        continue
                    if (not raw.get("disabled")) and n in reason_map:
                        stale_reason_names.append(n)
                    out.append(self._row_from_raw(raw, old.get(n) or {}, reason_map.get(n)))
                self.rows = sorted(out, key=lambda x: (x.get("name") or "").lower())
            if stale_reason_names:
                self._clear_disabled_reason_entries(stale_reason_names)
                self._clear_review_401_entries(stale_reason_names)

        c = self._cands(names, include_closed=False)
        if not c:
            return {"checked": 0, "invalid_401": 0, "invalid_quota": 0, "quota_ran": False}

        # 更新总数
        self._progress_update_total(len(c) + 10)
        quota_schedule = self._quota_check_schedule(rt)
        quota_should_run = bool(self._quota_checks_enabled()) and (bool(force_quota) or bool(quota_schedule.get("due")))

        chunk_size = max(1, min(len(c), max(1, rt["workers"], rt["quota_workers"])))
        all_probe = []
        all_quota = []
        canary_meta = {}

        def finalize_result(aborted=False):
            nonlocal quota_schedule
            bad401 = [x for x in all_probe if x.get("invalid_401")]
            auto_401_safety = self._auto_401_safety_summary(all_probe, rt)
            self.ns["write_json_file"](self._out_path(self.conf.get("output") or self.ns["DEFAULT_OUTPUT"]), bad401)
            badq = [x for x in all_quota if x.get("invalid_quota")]
            quota_ran = bool(quota_should_run and all_quota)
            if quota_ran:
                self.ns["write_json_file"](self._out_path(self.conf.get("quota_output") or self.ns["DEFAULT_QUOTA_OUTPUT"]), badq)
                if mark_quota_run and not aborted:
                    self._mark_quota_check_run()
                    quota_schedule = self._quota_check_schedule(rt)
            invalid_quota_names, invalid_quota_limit_only_names = self._collect_quota_action_names(all_quota)
            return {
                "checked": len(all_probe),
                "invalid_401": len(bad401),
                "invalid_quota": len(badq),
                "invalid_quota_names": invalid_quota_names,
                "invalid_quota_limit_only_names": invalid_quota_limit_only_names,
                "auto_401_safety": auto_401_safety,
                "quota_ran": quota_ran,
                "quota_disabled": False,
                "quota_next_ts": float(quota_schedule.get("next_ts") or 0),
                "quota_last_run_at": int(quota_schedule.get("last_run_at") or 0),
                "quota_interval_minutes": int(quota_schedule.get("interval_minutes") or DEFAULT_AUTO_QUOTA_CHECK_INTERVAL_MINUTES),
                "risk_guard_canary": dict(canary_meta or {}),
            }

        remaining = list(c)
        canary_size = self._risk_guard_canary_size(remaining, source="check_all_probe")
        if canary_size > 0:
            canary = remaining[:canary_size]
            self._progress_update_message(f"Risk Guard canary：先检测 {len(canary)} 个账号...")
            p = asyncio.run(
                self._probe_with_progress(
                    rt["base"], rt["token"], canary, rt["ua"], rt["chat_id"],
                    rt["workers"], rt["timeout"], rt["retries"], track=True,
                    risk_source="check_all_probe_canary",
                )
            )
            all_probe.extend(p)
            self._apply_probe(p)
            canary_meta = self._risk_guard_canary_assess("check_all_probe_canary", p)
            self._progress_set_extra(**self._live_counts())
            if canary_meta.get("aborted"):
                self._progress_update_message("Risk Guard canary 异常比例偏高，已停止本轮批量检测")
                return finalize_result(aborted=True)
            if quota_should_run:
                self._progress_update_message(f"Risk Guard canary：先检测 {len(canary)} 个账号额度...")
                q = asyncio.run(
                    self._quota_with_progress(
                        rt["base"],
                        rt["token"],
                        canary,
                        rt["ua"],
                        rt["chat_id"],
                        rt["quota_workers"],
                        rt["timeout"],
                        rt["retries"],
                        rt["weekly"],
                        rt["primary"],
                        track=False,
                        risk_source="check_all_quota_canary",
                    )
                )
                all_quota.extend(q)
                self._apply_quota(q)
                canary_meta = self._risk_guard_canary_assess("check_all_quota_canary", q)
                self._progress_set_extra(**self._live_counts())
                if canary_meta.get("aborted"):
                    self._progress_update_message("Risk Guard canary 额度检测异常比例偏高，已停止本轮批量检测")
                    return finalize_result(aborted=True)
            remaining = remaining[canary_size:]

        processed_prefix = len(c) - len(remaining)
        for i in range(0, len(remaining), chunk_size):
            chunk = remaining[i:i + chunk_size]
            shown_done = processed_prefix + i + len(chunk)

            self._progress_update_message(f"401检测中... ({shown_done}/{len(c)})")
            p = asyncio.run(self._probe_with_progress(rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                                                       rt["workers"], rt["timeout"], rt["retries"], track=True,
                                                       risk_source="check_all_probe"))
            all_probe.extend(p)
            self._apply_probe(p)
            if quota_should_run:
                self._progress_update_message(f"额度检测中... ({shown_done}/{len(c)})")
                q = asyncio.run(
                    self._quota_with_progress(
                        rt["base"],
                        rt["token"],
                        chunk,
                        rt["ua"],
                        rt["chat_id"],
                        rt["quota_workers"],
                        rt["timeout"],
                        rt["retries"],
                        rt["weekly"],
                        rt["primary"],
                        track=False,
                        risk_source="check_all_quota",
                    )
                )
                all_quota.extend(q)
                self._apply_quota(q)
            self._progress_set_extra(**self._live_counts())

        return finalize_result(aborted=False)

    def _delete_silent(self, names, rt, source="auto_401_delete"):
        """Delete without creating a new progress bar (used inside auto patrol)."""
        n = _names(names)
        if not n:
            return 0
        ret = asyncio.run(self.ns["delete_names"](rt["base"], rt["token"], n, rt["delete_workers"], rt["timeout"]))
        ok = {x.get("name") for x in ret if x.get("deleted")}
        with self.lock:
            self._refresh_standby_from_rows_locked()
            self.rows = [x for x in self.rows if x.get("name") not in ok]
            self.standby = {x for x in self.standby if x not in ok}
            self._clear_quota_recovery_retry_locked(ok)
            self._cleanup_quota_recovery_retry_locked()
        self._save_standby()
        if ok:
            self._clear_disabled_reason_entries(sorted(ok))
            self._clear_review_401_entries(sorted(ok))
            self._db_sync_rows(mark_missing=True)
        self._record_delete_event(source, len(ok))
        return len(ok)

    def _close_silent(self, names, rt, source=""):
        """Close without creating a new progress bar (used inside auto patrol)."""
        n = _names(names)
        if not n:
            return 0
        ret = asyncio.run(self._set_disabled_with_progress(rt["base"], rt["token"], n, True,
                                                            rt["close_workers"], rt["timeout"], track=False))
        ok = {x.get("name") for x in ret if x.get("updated")}
        with self.lock:
            for a in self.rows:
                if a.get("name") in ok:
                    a["disabled"] = True
            self._cleanup_quota_recovery_retry_locked()
        ok_names = sorted(x for x in ok if x)
        if ok_names:
            self._record_disabled_reasons(ok_names, source=source or "manual_close", status_code=401 if source == "auto_401_close" else 0)
            self._db_sync_rows(names=ok_names)
        if source == "auto_401_close":
            self._record_delete_event(source, len(ok))
        if source == "auto_401_close" and ok_names:
            self._record_401_review_entries(ok_names, source=source, status_code=401)
        return len(ok)

    def _enable_silent(self, names, rt, source="auto_enable"):
        """Enable without creating a new progress bar (used inside auto/protective flows)."""
        n = _names(names)
        if not n:
            return 0
        ret = asyncio.run(self.ns["enable_names"](rt["base"], rt["token"], n, rt["enable_workers"], rt["timeout"]))
        ok = {x.get("name") for x in ret if x.get("updated")}
        with self.lock:
            for a in self.rows:
                if a.get("name") in ok:
                    a["disabled"] = False
                    self._clear_disabled_reason_fields(a)
            self._cleanup_quota_recovery_retry_locked()
        ok_names = sorted(x for x in ok if x)
        if ok_names:
            self._clear_disabled_reason_entries(ok_names)
            self._db_sync_rows(names=ok_names)
            self._db_append_events([
                {
                    "panel_id": self._panel_meta()[0],
                    "name": name,
                    "event_type": "credential_enabled",
                    "event_source": str(source or "auto_enable"),
                    "status_key": "active",
                    "payload": {"reason": "keep_401_enabled_low_priority"},
                    "created_at": _now_ts(),
                }
                for name in ok_names
            ])
        return len(ok)

    def auto_start(self):
        with self.lock:
            if self.auto_running:
                return {"started": False}
            self.auto_running = True
            self.auto_status = "运行中"
            self.auto_last = {}
            self.auto_stop.clear()
        self._log("自动巡检已启动")

        def w():
            while not self.auto_stop.is_set():
                try:
                    d = self._auto_once()
                    with self.lock:
                        self.auto_last = d
                        self.auto_status = "运行中"
                except Exception as e:
                    with self.lock:
                        self.auto_status = f"异常: {e}"
                    self._log(f"自动巡检异常: {e}")

                wait_total = max(1, self._runtime(False)["auto_intv"] * 60)
                waited = 0
                while waited < wait_total and not self.auto_stop.is_set():
                    left = wait_total - waited
                    # 等待期间也更新进度信息
                    self._progress_start("auto_wait", wait_total, label="自动巡检等待中",
                                          extra={"next_scan_in": left, **self._live_counts()})
                    self._progress_update_message(f"下次巡检: {left}秒后")
                    with self.lock:
                        self.action_progress["done"] = waited
                    self._log(f"自动巡检状态心跳: {self._status_summary_text()} next_scan_in={left}s")
                    step = min(10, left)
                    if self.auto_stop.wait(step):
                        break
                    waited += step
                self._progress_finish("等待结束，准备下一轮巡检")
            with self.lock:
                self.auto_running = False
                if self.auto_status == "运行中":
                    self.auto_status = "已停止"
            self._progress_finish("自动巡检已停止")
            self._log("自动巡检线程已停止")

        threading.Thread(target=w, daemon=True).start()
        return {"started": True}

    def auto_stop_now(self):
        with self.lock:
            self.auto_running = False
            self.auto_status = "已停止"
        self.auto_stop.set()
        self._log("收到停止自动巡检请求")
        return {"stopped": True}


class WebState:
    def __init__(self, ns, conf, config_path):
        self.ns = ns
        self.config_path = config_path
        self.lock = threading.RLock()
        self.conf = dict(conf or {})
        self.states = {}
        self.panel_defs = {}
        self.panel_order = []
        self._child_identity = {}
        self._active_panel_id = ""
        self._active_panel_index = 0
        self._active_panel_total = 0
        self.action_progress = PanelState._empty_progress()
        self.auto_running = False
        self.auto_stop = threading.Event()
        self.auto_status = "未启动"
        self.auto_last = {}
        self.cpamanager_base = ""
        self._auto_next_run = {}
        self._auto_last_run_at = {}
        self._auto_next_401_run = {}
        self._auto_last_401_run_at = {}
        self._auto_next_frontier_run = {}
        self._auto_last_frontier_run_at = {}
        self._auto_next_discovery_quota_probe_run = {}
        self._auto_last_discovery_quota_probe_at = {}
        self._auto_next_priority_sync_run = {}
        self._auto_last_priority_sync_run_at = {}
        self._run_gate = threading.Lock()
        self._run_gate_meta = {}
        self.delete_history_path = _delete_history_path(config_path)
        self.email_stats_path = _email_stats_path(config_path)
        _ensure_delete_history_file(self.delete_history_path)
        with self.lock:
            self._normalize_conf_locked()
            self._sync_children_locked()

    @staticmethod
    def _next_big_patrol_ts(now_ts=None):
        now_dt = datetime.fromtimestamp(float(now_ts or time.time()), PRIORITY_SHANGHAI_TZ)
        target_dt = now_dt.replace(hour=AUTO_BIG_PATROL_HOUR, minute=AUTO_BIG_PATROL_MINUTE, second=0, microsecond=0)
        if now_dt >= target_dt:
            target_dt = target_dt + timedelta(days=1)
        return float(target_dt.timestamp())

    @staticmethod
    def _next_frontier_quota_ts(now_ts=None, interval_seconds=None):
        seconds = _i(interval_seconds, AUTO_PROBLEM_CREDENTIAL_INTERVAL_SECONDS, 60, 24 * 60 * 60)
        return float(now_ts or time.time()) + seconds

    @staticmethod
    def _next_discovery_quota_probe_ts(now_ts=None, interval_seconds=None):
        seconds = _i(
            interval_seconds,
            DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_INTERVAL_MINUTES * 60,
            60 * 60,
            30 * 24 * 60 * 60,
        )
        return float(now_ts or time.time()) + seconds

    @staticmethod
    def _next_auto_401_ts(interval_minutes, now_ts=None):
        return float(now_ts or time.time()) + max(60.0, float(_i(interval_minutes, 30, 1, 1440) * 60))

    @staticmethod
    def _next_priority_sync_ts(now_ts=None, hour=AUTO_PRIORITY_SYNC_HOUR, minute=AUTO_PRIORITY_SYNC_MINUTE):
        now_dt = datetime.fromtimestamp(float(now_ts or time.time()), PRIORITY_SHANGHAI_TZ)
        target_dt = now_dt.replace(
            hour=_i(hour, AUTO_PRIORITY_SYNC_HOUR, 0, 23),
            minute=_i(minute, AUTO_PRIORITY_SYNC_MINUTE, 0, 59),
            second=0,
            microsecond=0,
        )
        if now_dt >= target_dt:
            target_dt = target_dt + timedelta(days=1)
        return float(target_dt.timestamp())

    def _auto_task_jitter_config_locked(self, panel=None):
        panel = panel or {}
        enabled = panel.get("auto_task_jitter_enabled")
        if enabled is None:
            enabled = self.conf.get("auto_task_jitter_enabled", DEFAULT_AUTO_TASK_JITTER_ENABLED)
        min_seconds = panel.get("auto_task_jitter_min_seconds")
        if min_seconds in (None, ""):
            min_seconds = self.conf.get("auto_task_jitter_min_seconds", DEFAULT_AUTO_TASK_JITTER_MIN_SECONDS)
        max_seconds = panel.get("auto_task_jitter_max_seconds")
        if max_seconds in (None, ""):
            max_seconds = self.conf.get("auto_task_jitter_max_seconds", DEFAULT_AUTO_TASK_JITTER_MAX_SECONDS)
        min_seconds = _i(min_seconds, DEFAULT_AUTO_TASK_JITTER_MIN_SECONDS, 0, 24 * 60 * 60)
        max_seconds = _i(max_seconds, DEFAULT_AUTO_TASK_JITTER_MAX_SECONDS, 0, 24 * 60 * 60)
        if max_seconds < min_seconds:
            max_seconds = min_seconds
        return {"enabled": _b(enabled), "min_seconds": min_seconds, "max_seconds": max_seconds}

    def _auto_task_jitter_seconds_locked(self, panel=None, task_kind=""):
        cfg = self._auto_task_jitter_config_locked(panel)
        if not bool(cfg.get("enabled")):
            return 0
        lo = int(cfg.get("min_seconds") or 0)
        hi = int(cfg.get("max_seconds") or 0)
        if hi <= 0:
            return 0
        if hi < lo:
            hi = lo
        return lo + secrets.randbelow(max(1, hi - lo + 1))

    def _with_auto_jitter_locked(self, ts, panel=None, task_kind=""):
        try:
            base_ts = float(ts or 0)
        except Exception:
            base_ts = 0.0
        if base_ts <= 0:
            return base_ts
        return base_ts + float(self._auto_task_jitter_seconds_locked(panel, task_kind=task_kind))

    def _schedule_next_big_patrol_locked(self, panel, now_ts=None):
        return self._with_auto_jitter_locked(self._next_big_patrol_ts(now_ts), panel, "daily_big_patrol")

    def _schedule_next_auto_401_locked(self, panel, state, now_ts=None):
        return self._with_auto_jitter_locked(
            self._next_auto_401_ts(state._runtime(False)["auto_intv"], now_ts),
            panel,
            "auto_check_401",
        )

    def _schedule_next_frontier_locked(self, panel, now_ts=None):
        return self._with_auto_jitter_locked(
            self._next_frontier_quota_ts(now_ts, self._problem_credential_interval_seconds_locked(panel)),
            panel,
            "frontier_quota",
        )

    def _schedule_next_discovery_probe_locked(self, panel, now_ts=None):
        return self._with_auto_jitter_locked(
            self._next_discovery_quota_probe_ts(now_ts, self._discovery_quota_probe_interval_seconds_locked(panel)),
            panel,
            "discovery_quota_probe",
        )

    def _schedule_next_priority_sync_locked(self, panel, now_ts=None):
        sync_hour, sync_minute = self._auto_priority_sync_time_locked(panel)
        return self._with_auto_jitter_locked(
            self._next_priority_sync_ts(now_ts, sync_hour, sync_minute),
            panel,
            "priority_sync",
        )

    @staticmethod
    def _run_gate_op_label(op):
        return {
            "refresh": "刷新账号列表",
            "db_sync": "同步状态库",
            "check_401": "401检测",
            "check_quota": "额度检测",
            "check_all": "联合检测",
            "frontier_quota": "有问题凭证处理",
            "frontier_quota_check": "有问题凭证处理",
            "quota_recheck_due": "到点恢复检查",
            "discovery_quota_probe": "发现层 reset_at 慢探测",
            "rescue_401": "401救援",
            "manual_patrol": "手动大巡检",
            "daily_big_patrol": "大巡检",
            "auto_check_401": "自动401检测",
            "priority_sync": "每日优先级同步",
            "quota_reset_recovery": "到点恢复检查",
            "close": "关闭账号",
            "recover_closed": "恢复已关闭",
            "add_standby": "加入备用池",
            "remove_standby": "备用转活跃",
            "delete": "永久删除",
            "auto_start": "启动自动调度",
            "token_rescue_scan": "Token 急救扫描",
            "token_rescue_run": "Token 刷新急救",
        }.get(str(op or "").strip(), str(op or "").strip() or "任务")

    def _run_gate_claim(self, op, *, source="manual", panel_id="", panel_name="", wait=False, stop_event=None, poll_seconds=0.5):
        op = str(op or "").strip()
        panel_id = str(panel_id or "").strip()
        panel_name = str(panel_name or "").strip()
        while True:
            acquired = self._run_gate.acquire(blocking=False)
            if acquired:
                with self.lock:
                    self._run_gate_meta = {
                        "op": op,
                        "op_label": self._run_gate_op_label(op),
                        "source": str(source or "").strip() or "manual",
                        "panel_id": panel_id,
                        "panel_name": panel_name,
                        "started_at": int(time.time()),
                    }
                return True
            if not wait:
                return False
            if stop_event is not None and stop_event.wait(max(0.1, float(poll_seconds or 0.5))):
                return False

    def _run_gate_release(self):
        with self.lock:
            self._run_gate_meta = {}
        try:
            self._run_gate.release()
        except RuntimeError:
            pass

    def _run_gate_busy_message(self):
        with self.lock:
            meta = dict(self._run_gate_meta or {})
        op_label = str(meta.get("op_label") or meta.get("op") or "任务").strip() or "任务"
        source = str(meta.get("source") or "").strip()
        panel_name = str(meta.get("panel_name") or meta.get("panel_id") or "").strip()
        tail = f"（{panel_name}）" if panel_name else ""
        if source == "auto":
            return f"自动任务正在执行：{op_label}{tail}，请稍后再试。"
        if source == "manual":
            return f"已有手动任务正在执行：{op_label}{tail}，请稍后再试。"
        return f"已有任务正在执行：{op_label}{tail}，请稍后再试。"

    def _auto_big_patrol_enabled_locked(self, panel=None):
        panel = panel or {}
        value = panel.get("auto_big_patrol_enabled")
        if value is None:
            value = self.conf.get("auto_big_patrol_enabled", DEFAULT_AUTO_BIG_PATROL_ENABLED)
        return _b(value)

    def _auto_401_patrol_enabled_locked(self, panel=None):
        panel = panel or {}
        value = panel.get("auto_401_patrol_enabled")
        if value is None:
            value = self.conf.get("auto_401_patrol_enabled", DEFAULT_AUTO_401_PATROL_ENABLED)
        return _b(value)

    def _auto_priority_sync_enabled_locked(self, panel=None):
        panel = panel or {}
        value = panel.get("auto_priority_sync_enabled")
        if value is None:
            value = self.conf.get("auto_priority_sync_enabled", DEFAULT_AUTO_PRIORITY_SYNC_ENABLED)
        return _b(value)

    def _auto_discovery_quota_probe_enabled_locked(self, panel=None):
        panel = panel or {}
        value = panel.get("auto_discovery_quota_probe_enabled")
        if value is None:
            value = self.conf.get("auto_discovery_quota_probe_enabled", DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_ENABLED)
        return bool(QUOTA_CHECKS_ENABLED) and _b(value)

    def _auto_priority_sync_time_locked(self, panel=None):
        panel = panel or {}
        hour = panel.get("auto_priority_sync_hour")
        minute = panel.get("auto_priority_sync_minute")
        if hour in (None, ""):
            hour = self.conf.get("auto_priority_sync_hour", AUTO_PRIORITY_SYNC_HOUR)
        if minute in (None, ""):
            minute = self.conf.get("auto_priority_sync_minute", AUTO_PRIORITY_SYNC_MINUTE)
        return _i(hour, AUTO_PRIORITY_SYNC_HOUR, 0, 23), _i(minute, AUTO_PRIORITY_SYNC_MINUTE, 0, 59)

    def _problem_credential_interval_seconds_locked(self, panel=None):
        panel = panel or {}
        value = panel.get("auto_problem_credentials_interval_minutes")
        if value in (None, ""):
            value = self.conf.get("auto_problem_credentials_interval_minutes", DEFAULT_PROBLEM_CREDENTIAL_INTERVAL_MINUTES)
        minutes = _i(value, DEFAULT_PROBLEM_CREDENTIAL_INTERVAL_MINUTES, 1, 24 * 60)
        return max(60, minutes * 60)

    def _discovery_quota_probe_interval_seconds_locked(self, panel=None):
        panel = panel or {}
        value = panel.get("auto_discovery_quota_probe_interval_minutes")
        if value in (None, ""):
            value = self.conf.get("auto_discovery_quota_probe_interval_minutes", DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_INTERVAL_MINUTES)
        minutes = _i(value, DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_INTERVAL_MINUTES, 60, 30 * 24 * 60)
        return max(60 * 60, minutes * 60)

    def _run_priority_sync_ssh(self, panel_id=None):
        script_path = "/app/priority_sync_ssh.py"
        server_info_path = "/data/server-info.txt"
        known_hosts_path = "/data/known_hosts"
        if not os.path.exists(script_path):
            raise RuntimeError(f"missing script: {script_path}")
        if not os.path.exists(server_info_path):
            raise RuntimeError(f"missing server info: {server_info_path}")
        if not os.path.exists(known_hosts_path):
            raise RuntimeError(f"missing known_hosts: {known_hosts_path}")
        cmd = [
            "python",
            script_path,
            "apply",
            "--yes",
            "--priority-only",
            "--config",
            str(self.config_path),
            "--cpamanager-base",
            str(getattr(self, "cpamanager_base", "") or self.conf.get("cpamanager_base_url") or "http://127.0.0.1:8765"),
        ]
        target_panel = str(panel_id or "").strip()
        if target_panel:
            cmd.extend(["--panel", target_panel])
        env = os.environ.copy()
        env["CLIPROXY_SERVER_INFO_FILE"] = server_info_path
        env["CLIPROXY_SSH_KNOWN_HOSTS_FILE"] = known_hosts_path
        started_at = time.time()
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=1800,
            env=env,
            cwd="/app",
        )
        stdout = str(proc.stdout or "").strip()
        stderr = str(proc.stderr or "").strip()
        if proc.returncode != 0:
            raise RuntimeError(stderr or stdout or f"priority sync failed: rc={proc.returncode}")
        backup_stamp = ""
        changed = 0
        skipped_rate_limited = 0
        for line in stdout.splitlines():
            marker = "backup_stamp="
            idx = line.find(marker)
            if idx >= 0:
                backup_stamp = line[idx + len(marker):].strip()
            if line.startswith("changed="):
                changed = _i(line.split("=", 1)[1], changed, 0, 10 ** 9)
            if line.startswith("skipped_rate_limited="):
                skipped_rate_limited = _i(line.split("=", 1)[1], skipped_rate_limited, 0, 10 ** 9)
        return {
            "panel_id": target_panel,
            "backup_stamp": backup_stamp,
            "changed": changed,
            "skipped_rate_limited": skipped_rate_limited,
            "stdout": stdout,
            "stderr": stderr,
            "elapsed_seconds": round(time.time() - started_at, 2),
        }

    def _save(self):
        self.ns["write_json_file"](self.config_path, self.conf)

    def _persist_auto_enabled(self, enabled):
        enabled = bool(enabled)
        with self.lock:
            current = bool(self.conf.get("auto_enabled"))
            if current == enabled:
                return False
            self.conf["auto_enabled"] = enabled
        try:
            self._save()
        except Exception:
            with self.lock:
                self.conf["auto_enabled"] = current
            raise
        return True

    def _normalize_panel_item_locked(self, item, idx, used_ids):
        if not isinstance(item, dict):
            return None
        cleaned = dict(item)
        cleaned["base_url"] = str(cleaned.get("base_url") or cleaned.get("base") or "").strip().rstrip("/")
        token = str(cleaned.get("token") or cleaned.get("cpa_password") or "").strip()
        cleaned["token"] = token
        cleaned["cpa_password"] = token
        cleaned["target_type"] = str(cleaned.get("target_type") or cleaned.get("type") or "").strip().lower()
        cleaned["provider"] = str(cleaned.get("provider") or "").strip().lower()
        if "auto_check_interval_minutes" in cleaned:
            cleaned["auto_interval_minutes"] = _i(cleaned.get("auto_check_interval_minutes"), 30, 1, 1440)
        if "auto_allow_closed_scan" in cleaned:
            cleaned["auto_allow_scan_closed"] = bool(cleaned.get("auto_allow_closed_scan"))
        if "auto_recover_quota_resets" in cleaned and "auto_recover_quota_reset" not in cleaned:
            cleaned["auto_recover_quota_reset"] = bool(cleaned.get("auto_recover_quota_resets"))
        if "auto_recover_quota_reset" in cleaned:
            cleaned["auto_recover_quota_reset"] = bool(cleaned.get("auto_recover_quota_reset"))
        if "auto_big_patrol_enabled" in cleaned:
            cleaned["auto_big_patrol_enabled"] = _b(cleaned.get("auto_big_patrol_enabled"))
        if "auto_401_patrol_enabled" in cleaned:
            cleaned["auto_401_patrol_enabled"] = _b(cleaned.get("auto_401_patrol_enabled"))
        if "auto_priority_sync_enabled" in cleaned:
            cleaned["auto_priority_sync_enabled"] = _b(cleaned.get("auto_priority_sync_enabled"))
        if "auto_priority_sync_hour" in cleaned:
            cleaned["auto_priority_sync_hour"] = _i(cleaned.get("auto_priority_sync_hour"), AUTO_PRIORITY_SYNC_HOUR, 0, 23)
        if "auto_priority_sync_minute" in cleaned:
            cleaned["auto_priority_sync_minute"] = _i(cleaned.get("auto_priority_sync_minute"), AUTO_PRIORITY_SYNC_MINUTE, 0, 59)
        if "auto_problem_credentials_interval_minutes" in cleaned:
            cleaned["auto_problem_credentials_interval_minutes"] = _i(cleaned.get("auto_problem_credentials_interval_minutes"), DEFAULT_PROBLEM_CREDENTIAL_INTERVAL_MINUTES, 1, 24 * 60)
        if "auto_discovery_quota_probe_enabled" in cleaned:
            cleaned["auto_discovery_quota_probe_enabled"] = _b(cleaned.get("auto_discovery_quota_probe_enabled"))
        if "auto_discovery_quota_probe_interval_minutes" in cleaned:
            cleaned["auto_discovery_quota_probe_interval_minutes"] = _i(cleaned.get("auto_discovery_quota_probe_interval_minutes"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_INTERVAL_MINUTES, 60, 30 * 24 * 60)
        if "auto_discovery_quota_probe_limit" in cleaned:
            cleaned["auto_discovery_quota_probe_limit"] = _i(cleaned.get("auto_discovery_quota_probe_limit"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_LIMIT, 1, 100)
        if "auto_discovery_quota_probe_workers" in cleaned:
            cleaned["auto_discovery_quota_probe_workers"] = _i(cleaned.get("auto_discovery_quota_probe_workers"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_WORKERS, 1, 5)
        if "auto_discovery_quota_probe_min_age_hours" in cleaned:
            cleaned["auto_discovery_quota_probe_min_age_hours"] = _i(cleaned.get("auto_discovery_quota_probe_min_age_hours"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_AGE_HOURS, 0, 24 * 30)
        if "auto_discovery_quota_probe_retry_hours" in cleaned:
            cleaned["auto_discovery_quota_probe_retry_hours"] = _i(cleaned.get("auto_discovery_quota_probe_retry_hours"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_RETRY_HOURS, 1, 24 * 30)
        if "auto_discovery_quota_probe_min_cooldown_days" in cleaned:
            cleaned["auto_discovery_quota_probe_min_cooldown_days"] = _i(cleaned.get("auto_discovery_quota_probe_min_cooldown_days"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_COOLDOWN_DAYS, 0, 365)
        if "priority_reset_window_minutes" in cleaned:
            cleaned["priority_reset_window_minutes"] = _normalize_priority_reset_window_minutes(cleaned.get("priority_reset_window_minutes"))
        if "priority_write_limit_enabled" in cleaned:
            cleaned["priority_write_limit_enabled"] = _b(cleaned.get("priority_write_limit_enabled"))
        if "priority_write_limit_per_day" in cleaned:
            cleaned["priority_write_limit_per_day"] = _i(cleaned.get("priority_write_limit_per_day"), DEFAULT_PRIORITY_WRITE_LIMIT_PER_DAY, 0, 100)
        if "priority_write_limit_window_hours" in cleaned:
            cleaned["priority_write_limit_window_hours"] = _i(cleaned.get("priority_write_limit_window_hours"), DEFAULT_PRIORITY_WRITE_LIMIT_WINDOW_HOURS, 1, 24 * 30)
        if "risk_guard_enabled" in cleaned:
            cleaned["risk_guard_enabled"] = _b(cleaned.get("risk_guard_enabled"))
        if "risk_guard_touch_limit_per_day" in cleaned:
            cleaned["risk_guard_touch_limit_per_day"] = _i(cleaned.get("risk_guard_touch_limit_per_day"), DEFAULT_RISK_GUARD_TOUCH_LIMIT_PER_DAY, 0, 100)
        if "risk_guard_touch_window_hours" in cleaned:
            cleaned["risk_guard_touch_window_hours"] = _i(cleaned.get("risk_guard_touch_window_hours"), DEFAULT_RISK_GUARD_TOUCH_WINDOW_HOURS, 1, 24 * 30)
        if "risk_guard_circuit_min_checked" in cleaned:
            cleaned["risk_guard_circuit_min_checked"] = _i(cleaned.get("risk_guard_circuit_min_checked"), DEFAULT_RISK_GUARD_CIRCUIT_MIN_CHECKED, 1, 100000)
        if "risk_guard_degrade_ratio_percent" in cleaned:
            cleaned["risk_guard_degrade_ratio_percent"] = _i(cleaned.get("risk_guard_degrade_ratio_percent"), DEFAULT_RISK_GUARD_DEGRADE_RATIO_PERCENT, 1, 100)
        if "risk_guard_circuit_ratio_percent" in cleaned:
            cleaned["risk_guard_circuit_ratio_percent"] = _i(cleaned.get("risk_guard_circuit_ratio_percent"), DEFAULT_RISK_GUARD_CIRCUIT_RATIO_PERCENT, 1, 100)
        if "risk_guard_cooldown_minutes" in cleaned:
            cleaned["risk_guard_cooldown_minutes"] = _i(cleaned.get("risk_guard_cooldown_minutes"), DEFAULT_RISK_GUARD_COOLDOWN_MINUTES, 1, 24 * 60)
        if "risk_guard_degraded_discovery_limit" in cleaned:
            cleaned["risk_guard_degraded_discovery_limit"] = _i(cleaned.get("risk_guard_degraded_discovery_limit"), DEFAULT_RISK_GUARD_DEGRADED_DISCOVERY_LIMIT, 1, 100)
        if "risk_guard_degraded_workers" in cleaned:
            cleaned["risk_guard_degraded_workers"] = _i(cleaned.get("risk_guard_degraded_workers"), DEFAULT_RISK_GUARD_DEGRADED_WORKERS, 1, 5)
        if "risk_guard_quarantine_days" in cleaned:
            cleaned["risk_guard_quarantine_days"] = _i(cleaned.get("risk_guard_quarantine_days"), DEFAULT_RISK_GUARD_QUARANTINE_DAYS, 0, 365)
        if "risk_guard_canary_enabled" in cleaned:
            cleaned["risk_guard_canary_enabled"] = _b(cleaned.get("risk_guard_canary_enabled"))
        if "risk_guard_canary_size" in cleaned:
            cleaned["risk_guard_canary_size"] = _i(cleaned.get("risk_guard_canary_size"), DEFAULT_RISK_GUARD_CANARY_SIZE, 1, 100)
        if "risk_guard_canary_min_candidates" in cleaned:
            cleaned["risk_guard_canary_min_candidates"] = _i(cleaned.get("risk_guard_canary_min_candidates"), DEFAULT_RISK_GUARD_CANARY_MIN_CANDIDATES, 1, 100000)
        if "risk_guard_canary_bad_ratio_percent" in cleaned:
            cleaned["risk_guard_canary_bad_ratio_percent"] = _i(cleaned.get("risk_guard_canary_bad_ratio_percent"), DEFAULT_RISK_GUARD_CANARY_BAD_RATIO_PERCENT, 1, 100)
        if "auto_task_jitter_enabled" in cleaned:
            cleaned["auto_task_jitter_enabled"] = _b(cleaned.get("auto_task_jitter_enabled"))
        if "auto_task_jitter_min_seconds" in cleaned:
            cleaned["auto_task_jitter_min_seconds"] = _i(cleaned.get("auto_task_jitter_min_seconds"), DEFAULT_AUTO_TASK_JITTER_MIN_SECONDS, 0, 24 * 60 * 60)
        if "auto_task_jitter_max_seconds" in cleaned:
            cleaned["auto_task_jitter_max_seconds"] = _i(cleaned.get("auto_task_jitter_max_seconds"), DEFAULT_AUTO_TASK_JITTER_MAX_SECONDS, 0, 24 * 60 * 60)
            if cleaned.get("auto_task_jitter_max_seconds") < _i(cleaned.get("auto_task_jitter_min_seconds"), DEFAULT_AUTO_TASK_JITTER_MIN_SECONDS, 0, 24 * 60 * 60):
                cleaned["auto_task_jitter_max_seconds"] = _i(cleaned.get("auto_task_jitter_min_seconds"), DEFAULT_AUTO_TASK_JITTER_MIN_SECONDS, 0, 24 * 60 * 60)
        if "priority_adaptive_rotation_enabled" in cleaned:
            cleaned["priority_adaptive_rotation_enabled"] = _b(cleaned.get("priority_adaptive_rotation_enabled"))
        if "priority_rotation_bucket_min_size" in cleaned:
            cleaned["priority_rotation_bucket_min_size"] = _i(cleaned.get("priority_rotation_bucket_min_size"), DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE, 1, 10000)
        if "priority_rotation_bucket_max_size" in cleaned:
            cleaned["priority_rotation_bucket_max_size"] = _i(cleaned.get("priority_rotation_bucket_max_size"), DEFAULT_PRIORITY_ROTATION_BUCKET_MAX_SIZE, 1, 10000)
            if cleaned.get("priority_rotation_bucket_max_size") < _i(cleaned.get("priority_rotation_bucket_min_size"), DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE, 1, 10000):
                cleaned["priority_rotation_bucket_max_size"] = _i(cleaned.get("priority_rotation_bucket_min_size"), DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE, 1, 10000)
        if "priority_rotation_target_buckets" in cleaned:
            cleaned["priority_rotation_target_buckets"] = _i(cleaned.get("priority_rotation_target_buckets"), DEFAULT_PRIORITY_ROTATION_TARGET_BUCKETS, 1, 1000)
        if "priority_discovery_injection_enabled" in cleaned:
            cleaned["priority_discovery_injection_enabled"] = _b(cleaned.get("priority_discovery_injection_enabled"))
        if "priority_discovery_injection_ratio_percent" in cleaned:
            cleaned["priority_discovery_injection_ratio_percent"] = _i(cleaned.get("priority_discovery_injection_ratio_percent"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_RATIO_PERCENT, 0, 100)
        if "priority_discovery_injection_min_per_bucket" in cleaned:
            cleaned["priority_discovery_injection_min_per_bucket"] = _i(cleaned.get("priority_discovery_injection_min_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_MIN_PER_BUCKET, 0, 1000)
        if "priority_discovery_injection_max_per_bucket" in cleaned:
            cleaned["priority_discovery_injection_max_per_bucket"] = _i(cleaned.get("priority_discovery_injection_max_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_MAX_PER_BUCKET, 0, 1000)
        if "priority_discovery_injection_slots_per_bucket" in cleaned:
            cleaned["priority_discovery_injection_slots_per_bucket"] = _i(cleaned.get("priority_discovery_injection_slots_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET, 1, 16)
        if "priority_discovery_injection_rotation_days" in cleaned:
            cleaned["priority_discovery_injection_rotation_days"] = _i(cleaned.get("priority_discovery_injection_rotation_days"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_ROTATION_DAYS, 1, 365)
        if "priority_discovery_cooldown_enabled" in cleaned:
            cleaned["priority_discovery_cooldown_enabled"] = _b(cleaned.get("priority_discovery_cooldown_enabled"))
        if "priority_discovery_cooldown_after_hours" in cleaned:
            cleaned["priority_discovery_cooldown_after_hours"] = _i(cleaned.get("priority_discovery_cooldown_after_hours"), DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_AFTER_HOURS, 1, 24 * 30)
        if "priority_discovery_cooldown_max_days" in cleaned:
            cleaned["priority_discovery_cooldown_max_days"] = _i(cleaned.get("priority_discovery_cooldown_max_days"), DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_MAX_DAYS, 0, 365)
        if "auto_401_action" in cleaned:
            cleaned["auto_action_401"] = "仅标记"
        cleaned["auto_action_401"] = "仅标记"
        if "auto_quota_action" in cleaned:
            aq = str(cleaned.get("auto_quota_action") or "").strip().lower()
            if aq in ("delete", "del", "remove", "删除"):
                cleaned["auto_action_quota"] = "删除"
            elif aq in ("mark", "only_mark", "仅标记"):
                cleaned["auto_action_quota"] = "仅标记"
            else:
                cleaned["auto_action_quota"] = "关闭"
        cleaned.pop("base", None)
        cleaned.pop("type", None)
        cleaned.pop("panel_name", None)
        cleaned.pop("label", None)
        cleaned.pop("auto_check_interval_minutes", None)
        cleaned.pop("auto_allow_closed_scan", None)
        cleaned.pop("auto_401_action", None)
        cleaned.pop("auto_quota_action", None)
        cleaned.pop("auto_recover_quota_resets", None)
        raw_name = str(item.get("name") or item.get("panel_name") or item.get("label") or "").strip()
        base_id = _panel_slug(cleaned.get("id") or cleaned.get("panel_id") or raw_name or cleaned.get("base_url") or f"panel-{idx + 1}") or f"panel-{idx + 1}"
        panel_id = base_id
        suffix = 2
        while panel_id in used_ids:
            panel_id = f"{base_id}-{suffix}"
            suffix += 1
        used_ids.add(panel_id)
        cleaned["id"] = panel_id
        cleaned["name"] = raw_name or f"面板{idx + 1}"
        cleaned["enabled"] = True if "enabled" not in item else _b(item.get("enabled"))
        cleaned.pop("panel_id", None)
        return cleaned

    def _normalize_panels_locked(self):
        panels = self.conf.get("panels")
        if not isinstance(panels, list):
            self.conf.pop("panels", None)
            return
        used_ids = set()
        out = []
        for idx, item in enumerate(panels):
            normalized = self._normalize_panel_item_locked(item, idx, used_ids)
            if normalized is not None:
                out.append(normalized)
        self.conf["panels"] = out

    def _normalize_conf_locked(self):
        self.conf["base_url"] = str(self.conf.get("base_url") or "").strip().rstrip("/")
        token = str(self.conf.get("token") or self.conf.get("cpa_password") or "").strip()
        self.conf["token"] = token
        self.conf["cpa_password"] = token
        self.conf["auto_enabled"] = _b(self.conf.get("auto_enabled", False))
        self.conf["target_type"] = str(self.conf.get("target_type") or self.ns["DEFAULT_TARGET_TYPE"]).strip().lower()
        self.conf["provider"] = str(self.conf.get("provider") or "").strip().lower()
        if "auto_check_interval_minutes" in self.conf:
            self.conf["auto_interval_minutes"] = _i(self.conf.get("auto_check_interval_minutes"), 30, 1, 1440)
        if "auto_allow_closed_scan" in self.conf:
            self.conf["auto_allow_scan_closed"] = bool(self.conf.get("auto_allow_closed_scan"))
        if "auto_recover_quota_resets" in self.conf and "auto_recover_quota_reset" not in self.conf:
            self.conf["auto_recover_quota_reset"] = bool(self.conf.get("auto_recover_quota_resets"))
        if "auto_recover_quota_reset" in self.conf:
            self.conf["auto_recover_quota_reset"] = bool(self.conf.get("auto_recover_quota_reset"))
        self.conf["auto_big_patrol_enabled"] = _b(self.conf.get("auto_big_patrol_enabled", DEFAULT_AUTO_BIG_PATROL_ENABLED))
        self.conf["auto_401_patrol_enabled"] = _b(self.conf.get("auto_401_patrol_enabled", DEFAULT_AUTO_401_PATROL_ENABLED))
        self.conf["auto_priority_sync_enabled"] = _b(self.conf.get("auto_priority_sync_enabled", DEFAULT_AUTO_PRIORITY_SYNC_ENABLED))
        self.conf["auto_priority_sync_hour"] = _i(self.conf.get("auto_priority_sync_hour"), AUTO_PRIORITY_SYNC_HOUR, 0, 23)
        self.conf["auto_priority_sync_minute"] = _i(self.conf.get("auto_priority_sync_minute"), AUTO_PRIORITY_SYNC_MINUTE, 0, 59)
        self.conf["priority_reset_window_minutes"] = _normalize_priority_reset_window_minutes(self.conf.get("priority_reset_window_minutes"))
        self.conf["priority_adaptive_rotation_enabled"] = _b(self.conf.get("priority_adaptive_rotation_enabled", DEFAULT_PRIORITY_ADAPTIVE_ROTATION_ENABLED))
        self.conf["priority_rotation_bucket_min_size"] = _i(self.conf.get("priority_rotation_bucket_min_size"), DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE, 1, 10000)
        self.conf["priority_rotation_bucket_max_size"] = _i(self.conf.get("priority_rotation_bucket_max_size"), DEFAULT_PRIORITY_ROTATION_BUCKET_MAX_SIZE, 1, 10000)
        if self.conf["priority_rotation_bucket_max_size"] < self.conf["priority_rotation_bucket_min_size"]:
            self.conf["priority_rotation_bucket_max_size"] = self.conf["priority_rotation_bucket_min_size"]
        self.conf["priority_rotation_target_buckets"] = _i(self.conf.get("priority_rotation_target_buckets"), DEFAULT_PRIORITY_ROTATION_TARGET_BUCKETS, 1, 1000)
        self.conf["priority_discovery_injection_enabled"] = _b(self.conf.get("priority_discovery_injection_enabled", DEFAULT_PRIORITY_DISCOVERY_INJECTION_ENABLED))
        self.conf["priority_discovery_injection_ratio_percent"] = _i(self.conf.get("priority_discovery_injection_ratio_percent"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_RATIO_PERCENT, 0, 100)
        self.conf["priority_discovery_injection_min_per_bucket"] = _i(self.conf.get("priority_discovery_injection_min_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_MIN_PER_BUCKET, 0, 1000)
        self.conf["priority_discovery_injection_max_per_bucket"] = _i(self.conf.get("priority_discovery_injection_max_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_MAX_PER_BUCKET, 0, 1000)
        self.conf["priority_discovery_injection_slots_per_bucket"] = _i(self.conf.get("priority_discovery_injection_slots_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET, 1, 16)
        self.conf["priority_discovery_injection_rotation_days"] = _i(self.conf.get("priority_discovery_injection_rotation_days"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_ROTATION_DAYS, 1, 365)
        self.conf["priority_discovery_cooldown_enabled"] = _b(self.conf.get("priority_discovery_cooldown_enabled", DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_ENABLED))
        self.conf["priority_discovery_cooldown_after_hours"] = _i(self.conf.get("priority_discovery_cooldown_after_hours"), DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_AFTER_HOURS, 1, 24 * 30)
        self.conf["priority_discovery_cooldown_max_days"] = _i(self.conf.get("priority_discovery_cooldown_max_days"), DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_MAX_DAYS, 0, 365)
        self.conf["priority_write_limit_enabled"] = _b(self.conf.get("priority_write_limit_enabled", DEFAULT_PRIORITY_WRITE_LIMIT_ENABLED))
        self.conf["priority_write_limit_per_day"] = _i(self.conf.get("priority_write_limit_per_day"), DEFAULT_PRIORITY_WRITE_LIMIT_PER_DAY, 0, 100)
        self.conf["priority_write_limit_window_hours"] = _i(self.conf.get("priority_write_limit_window_hours"), DEFAULT_PRIORITY_WRITE_LIMIT_WINDOW_HOURS, 1, 24 * 30)
        self.conf["risk_guard_enabled"] = _b(self.conf.get("risk_guard_enabled", DEFAULT_RISK_GUARD_ENABLED))
        self.conf["risk_guard_touch_limit_per_day"] = _i(self.conf.get("risk_guard_touch_limit_per_day"), DEFAULT_RISK_GUARD_TOUCH_LIMIT_PER_DAY, 0, 100)
        self.conf["risk_guard_touch_window_hours"] = _i(self.conf.get("risk_guard_touch_window_hours"), DEFAULT_RISK_GUARD_TOUCH_WINDOW_HOURS, 1, 24 * 30)
        self.conf["risk_guard_circuit_min_checked"] = _i(self.conf.get("risk_guard_circuit_min_checked"), DEFAULT_RISK_GUARD_CIRCUIT_MIN_CHECKED, 1, 100000)
        self.conf["risk_guard_degrade_ratio_percent"] = _i(self.conf.get("risk_guard_degrade_ratio_percent"), DEFAULT_RISK_GUARD_DEGRADE_RATIO_PERCENT, 1, 100)
        self.conf["risk_guard_circuit_ratio_percent"] = _i(self.conf.get("risk_guard_circuit_ratio_percent"), DEFAULT_RISK_GUARD_CIRCUIT_RATIO_PERCENT, 1, 100)
        self.conf["risk_guard_cooldown_minutes"] = _i(self.conf.get("risk_guard_cooldown_minutes"), DEFAULT_RISK_GUARD_COOLDOWN_MINUTES, 1, 24 * 60)
        self.conf["risk_guard_degraded_discovery_limit"] = _i(self.conf.get("risk_guard_degraded_discovery_limit"), DEFAULT_RISK_GUARD_DEGRADED_DISCOVERY_LIMIT, 1, 100)
        self.conf["risk_guard_degraded_workers"] = _i(self.conf.get("risk_guard_degraded_workers"), DEFAULT_RISK_GUARD_DEGRADED_WORKERS, 1, 5)
        self.conf["risk_guard_quarantine_days"] = _i(self.conf.get("risk_guard_quarantine_days"), DEFAULT_RISK_GUARD_QUARANTINE_DAYS, 0, 365)
        self.conf["risk_guard_canary_enabled"] = _b(self.conf.get("risk_guard_canary_enabled", DEFAULT_RISK_GUARD_CANARY_ENABLED))
        self.conf["risk_guard_canary_size"] = _i(self.conf.get("risk_guard_canary_size"), DEFAULT_RISK_GUARD_CANARY_SIZE, 1, 100)
        self.conf["risk_guard_canary_min_candidates"] = _i(self.conf.get("risk_guard_canary_min_candidates"), DEFAULT_RISK_GUARD_CANARY_MIN_CANDIDATES, 1, 100000)
        self.conf["risk_guard_canary_bad_ratio_percent"] = _i(self.conf.get("risk_guard_canary_bad_ratio_percent"), DEFAULT_RISK_GUARD_CANARY_BAD_RATIO_PERCENT, 1, 100)
        self.conf["auto_task_jitter_enabled"] = _b(self.conf.get("auto_task_jitter_enabled", DEFAULT_AUTO_TASK_JITTER_ENABLED))
        self.conf["auto_task_jitter_min_seconds"] = _i(self.conf.get("auto_task_jitter_min_seconds"), DEFAULT_AUTO_TASK_JITTER_MIN_SECONDS, 0, 24 * 60 * 60)
        self.conf["auto_task_jitter_max_seconds"] = _i(self.conf.get("auto_task_jitter_max_seconds"), DEFAULT_AUTO_TASK_JITTER_MAX_SECONDS, 0, 24 * 60 * 60)
        if self.conf["auto_task_jitter_max_seconds"] < self.conf["auto_task_jitter_min_seconds"]:
            self.conf["auto_task_jitter_max_seconds"] = self.conf["auto_task_jitter_min_seconds"]
        self.conf["auto_problem_credentials_interval_minutes"] = _i(
            self.conf.get("auto_problem_credentials_interval_minutes"),
            DEFAULT_PROBLEM_CREDENTIAL_INTERVAL_MINUTES,
            1,
            24 * 60,
        )
        self.conf["auto_discovery_quota_probe_enabled"] = _b(
            self.conf.get("auto_discovery_quota_probe_enabled", DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_ENABLED)
        )
        self.conf["auto_discovery_quota_probe_interval_minutes"] = _i(
            self.conf.get("auto_discovery_quota_probe_interval_minutes"),
            DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_INTERVAL_MINUTES,
            60,
            30 * 24 * 60,
        )
        self.conf["auto_discovery_quota_probe_limit"] = _i(
            self.conf.get("auto_discovery_quota_probe_limit"),
            DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_LIMIT,
            1,
            100,
        )
        self.conf["auto_discovery_quota_probe_workers"] = _i(
            self.conf.get("auto_discovery_quota_probe_workers"),
            DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_WORKERS,
            1,
            5,
        )
        self.conf["auto_discovery_quota_probe_min_age_hours"] = _i(
            self.conf.get("auto_discovery_quota_probe_min_age_hours"),
            DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_AGE_HOURS,
            0,
            24 * 30,
        )
        self.conf["auto_discovery_quota_probe_retry_hours"] = _i(
            self.conf.get("auto_discovery_quota_probe_retry_hours"),
            DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_RETRY_HOURS,
            1,
            24 * 30,
        )
        self.conf["auto_discovery_quota_probe_min_cooldown_days"] = _i(
            self.conf.get("auto_discovery_quota_probe_min_cooldown_days"),
            DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_COOLDOWN_DAYS,
            0,
            365,
        )
        if "auto_401_action" in self.conf:
            self.conf["auto_action_401"] = "仅标记"
        self.conf["auto_action_401"] = "仅标记"
        if "auto_quota_action" in self.conf:
            aq = str(self.conf.get("auto_quota_action") or "").strip().lower()
            if aq in ("delete", "del", "remove", "删除"):
                self.conf["auto_action_quota"] = "删除"
            elif aq in ("mark", "only_mark", "仅标记"):
                self.conf["auto_action_quota"] = "仅标记"
            else:
                self.conf["auto_action_quota"] = "关闭"
        self.conf.pop("auto_check_interval_minutes", None)
        self.conf.pop("auto_allow_closed_scan", None)
        self.conf.pop("auto_401_action", None)
        self.conf.pop("auto_quota_action", None)
        self.conf.pop("auto_recover_quota_resets", None)
        self._normalize_panels_locked()

    def _panel_defs_locked(self):
        panels = self.conf.get("panels")
        if isinstance(panels, list) and panels:
            return [dict(p) for p in panels if isinstance(p, dict)]
        if not self.conf.get("base_url") and not self.conf.get("token"):
            return []
        used_ids = set()
        legacy = self._normalize_panel_item_locked({
            "id": _panel_slug(self.conf.get("base_url") or "panel-1") or "panel-1",
            "name": "默认面板",
            "base_url": self.conf.get("base_url") or "",
            "token": self.conf.get("token") or "",
            "enabled": True,
        }, 0, used_ids)
        return [legacy] if legacy else []

    def _panelized_output_value(self, value, panel_id):
        path_text = str(value or "").strip()
        if not path_text:
            return path_text
        path = self.ns["Path"](path_text)
        if path.suffix:
            return str(path.with_name(f"{path.stem}.{panel_id}{path.suffix}"))
        return str(path.with_name(f"{path.name}.{panel_id}"))

    def _build_panel_conf_locked(self, panel, panel_count):
        merged = dict(self.conf)
        merged.pop("panels", None)
        merged.update(panel)
        merged["base_url"] = str(panel.get("base_url") or "").strip().rstrip("/")
        token = str(panel.get("token") or panel.get("cpa_password") or "").strip()
        merged["token"] = token
        merged["cpa_password"] = token
        if panel_count > 1:
            path_defaults = {
                "output": self.ns["DEFAULT_OUTPUT"],
                "quota_output": self.ns["DEFAULT_QUOTA_OUTPUT"],
                "active_quota_output": self.ns["DEFAULT_ACTIVE_QUOTA_OUTPUT"],
                "standby_output": self.ns["DEFAULT_STANDBY_OUTPUT"],
            }
            for key, default in path_defaults.items():
                if key not in panel:
                    merged[key] = self._panelized_output_value(merged.get(key) or default, panel["id"])
        return merged

    def _sync_children_locked(self):
        old_states = dict(self.states)
        defs = self._panel_defs_locked()
        total = len(defs)
        new_states = {}
        new_defs = {}
        new_identity = {}
        order = []
        for panel in defs:
            panel_id = str(panel.get("id") or "").strip()
            if not panel_id:
                continue
            child_conf = self._build_panel_conf_locked(panel, total)
            identity = (
                child_conf.get("base_url") or "",
                child_conf.get("token") or "",
                child_conf.get("output") or "",
                child_conf.get("quota_output") or "",
                child_conf.get("active_quota_output") or "",
                child_conf.get("standby_output") or "",
            )
            existing = self.states.get(panel_id)
            if existing is not None and self._child_identity.get(panel_id) == identity:
                existing.conf = dict(child_conf)
                child = existing
            else:
                child = PanelState(self.ns, child_conf, self.config_path)
            new_states[panel_id] = child
            new_defs[panel_id] = dict(panel)
            new_identity[panel_id] = identity
            order.append(panel_id)
        self.states = new_states
        self.panel_defs = new_defs
        self.panel_order = order
        self._child_identity = new_identity
        if self._active_panel_id and self._active_panel_id not in self.states:
            self._active_panel_id = ""
            self._active_panel_index = 0
            self._active_panel_total = 0
        reused = {id(state) for state in self.states.values()}
        for state in old_states.values():
            if id(state) in reused:
                continue
            try:
                state.close()
            except Exception:
                pass

    def update_conf(self, data):
        if not isinstance(data, dict):
            return
        with self.lock:
            self.conf.update(data)
            self._normalize_conf_locked()
            self._sync_children_locked()
            self._recompute_auto_schedule_locked()
        self._save()
        self.sync_auto_runtime_with_config()

    def sync_auto_runtime_with_config(self, startup=False):
        with self.lock:
            desired = bool(self.conf.get("auto_enabled"))
            running = bool(self.auto_running)
        if desired:
            if running:
                return
            try:
                self.auto_start(persist=False)
            except Exception as e:
                with self.lock:
                    self.auto_running = False
                    self.auto_status = f"{'自动调度未恢复' if startup else '自动调度待启动'}: {e}"
        elif running:
            self.auto_stop_now(persist=False)

    def _recompute_auto_schedule_locked(self, now_ts=None):
        now_ts = float(now_ts or time.time())
        valid_ids = set(self.panel_order)
        self._auto_next_run = {pid: ts for pid, ts in self._auto_next_run.items() if pid in valid_ids}
        self._auto_last_run_at = {pid: ts for pid, ts in self._auto_last_run_at.items() if pid in valid_ids}
        self._auto_next_401_run = {pid: ts for pid, ts in self._auto_next_401_run.items() if pid in valid_ids}
        self._auto_last_401_run_at = {pid: ts for pid, ts in self._auto_last_401_run_at.items() if pid in valid_ids}
        self._auto_next_frontier_run = {pid: ts for pid, ts in self._auto_next_frontier_run.items() if pid in valid_ids}
        self._auto_last_frontier_run_at = {pid: ts for pid, ts in self._auto_last_frontier_run_at.items() if pid in valid_ids}
        self._auto_next_discovery_quota_probe_run = {pid: ts for pid, ts in self._auto_next_discovery_quota_probe_run.items() if pid in valid_ids}
        self._auto_last_discovery_quota_probe_at = {pid: ts for pid, ts in self._auto_last_discovery_quota_probe_at.items() if pid in valid_ids}
        self._auto_next_priority_sync_run = {pid: ts for pid, ts in self._auto_next_priority_sync_run.items() if pid in valid_ids}
        self._auto_last_priority_sync_run_at = {pid: ts for pid, ts in self._auto_last_priority_sync_run_at.items() if pid in valid_ids}
        if not self.auto_running:
            return
        for pid in self.panel_order:
            panel = self.panel_defs.get(pid) or {}
            if panel.get("enabled") is False:
                self._auto_next_run.pop(pid, None)
                self._auto_next_401_run.pop(pid, None)
                self._auto_next_frontier_run.pop(pid, None)
                self._auto_next_discovery_quota_probe_run.pop(pid, None)
                self._auto_next_priority_sync_run.pop(pid, None)
                continue
            state = self.states.get(pid)
            if state is None:
                continue
            if self._auto_big_patrol_enabled_locked(panel):
                if float(self._auto_next_run.get(pid) or 0) <= 0:
                    self._auto_next_run[pid] = self._schedule_next_big_patrol_locked(panel, now_ts)
            else:
                self._auto_next_run.pop(pid, None)
            if self._auto_401_patrol_enabled_locked(panel):
                if float(self._auto_next_401_run.get(pid) or 0) <= 0:
                    self._auto_next_401_run[pid] = self._schedule_next_auto_401_locked(panel, state, now_ts)
            else:
                self._auto_next_401_run.pop(pid, None)
            if float(self._auto_next_frontier_run.get(pid) or 0) <= 0:
                self._auto_next_frontier_run[pid] = self._schedule_next_frontier_locked(panel, now_ts)
            if self._auto_discovery_quota_probe_enabled_locked(panel):
                if float(self._auto_next_discovery_quota_probe_run.get(pid) or 0) <= 0:
                    self._auto_next_discovery_quota_probe_run[pid] = self._schedule_next_discovery_probe_locked(panel, now_ts)
            else:
                self._auto_next_discovery_quota_probe_run.pop(pid, None)
            if self._auto_priority_sync_enabled_locked(panel):
                if float(self._auto_next_priority_sync_run.get(pid) or 0) <= 0:
                    self._auto_next_priority_sync_run[pid] = self._schedule_next_priority_sync_locked(panel, now_ts)
            else:
                self._auto_next_priority_sync_run.pop(pid, None)

    def auto_schedule_snapshot(self):
        with self.lock:
            running = bool(self.auto_running)
            panel_defs = {str(pid): dict(panel or {}) for pid, panel in self.panel_defs.items()}
            next_run = {str(pid): int(float(ts)) for pid, ts in self._auto_next_run.items() if float(ts) > 0}
            last_run = {str(pid): int(float(ts)) for pid, ts in self._auto_last_run_at.items() if float(ts) > 0}
            next_401 = {str(pid): int(float(ts)) for pid, ts in self._auto_next_401_run.items() if float(ts) > 0}
            last_401 = {str(pid): int(float(ts)) for pid, ts in self._auto_last_401_run_at.items() if float(ts) > 0}
            next_frontier = {str(pid): int(float(ts)) for pid, ts in self._auto_next_frontier_run.items() if float(ts) > 0}
            last_frontier = {str(pid): int(float(ts)) for pid, ts in self._auto_last_frontier_run_at.items() if float(ts) > 0}
            next_discovery_probe = {str(pid): int(float(ts)) for pid, ts in self._auto_next_discovery_quota_probe_run.items() if float(ts) > 0}
            last_discovery_probe = {str(pid): int(float(ts)) for pid, ts in self._auto_last_discovery_quota_probe_at.items() if float(ts) > 0}
            next_priority_sync = {str(pid): int(float(ts)) for pid, ts in self._auto_next_priority_sync_run.items() if float(ts) > 0}
            last_priority_sync = {str(pid): int(float(ts)) for pid, ts in self._auto_last_priority_sync_run_at.items() if float(ts) > 0}
            states = {str(pid): self.states.get(pid) for pid in self.panel_order}
            root_big_patrol_enabled = self.conf.get("auto_big_patrol_enabled", DEFAULT_AUTO_BIG_PATROL_ENABLED)
            root_401_patrol_enabled = self.conf.get("auto_401_patrol_enabled", DEFAULT_AUTO_401_PATROL_ENABLED)
            root_priority_sync_enabled = self.conf.get("auto_priority_sync_enabled", DEFAULT_AUTO_PRIORITY_SYNC_ENABLED)
            root_discovery_probe_enabled = self.conf.get("auto_discovery_quota_probe_enabled", DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_ENABLED)
            jitter = self._auto_task_jitter_config_locked()
        panels = {}
        for pid, panel in panel_defs.items():
            big_patrol_enabled = _b(panel.get("auto_big_patrol_enabled", root_big_patrol_enabled))
            auto_401_patrol_enabled = _b(panel.get("auto_401_patrol_enabled", root_401_patrol_enabled))
            priority_sync_enabled = _b(panel.get("auto_priority_sync_enabled", root_priority_sync_enabled))
            discovery_quota_probe_enabled = bool(QUOTA_CHECKS_ENABLED) and _b(panel.get("auto_discovery_quota_probe_enabled", root_discovery_probe_enabled))
            next_recovery_at = 0
            next_rescue_at = 0
            rescue_due_count = 0
            state = states.get(pid)
            if running and panel.get("enabled") is not False and state is not None:
                try:
                    next_recovery_at = int(float((state.quota_reset_recovery_plan(time.time()) or {}).get("next_ts") or 0))
                except Exception:
                    next_recovery_at = 0
                try:
                    rescue_plan = state.rescue_401_plan(time.time()) or {}
                    rescue_due_count = int(rescue_plan.get("due_count") or 0)
                    next_rescue_at = int(float(rescue_plan.get("next_ts") or 0))
                except Exception:
                    next_rescue_at = 0
                    rescue_due_count = 0
            candidates = []
            if next_run.get(pid):
                candidates.append(("big_patrol", int(next_run.get(pid) or 0)))
            if next_401.get(pid):
                candidates.append(("auto_check_401", int(next_401.get(pid) or 0)))
            if next_frontier.get(pid):
                candidates.append(("frontier_quota", int(next_frontier.get(pid) or 0)))
            if next_discovery_probe.get(pid):
                candidates.append(("discovery_quota_probe", int(next_discovery_probe.get(pid) or 0)))
            if next_priority_sync.get(pid):
                candidates.append(("priority_sync", int(next_priority_sync.get(pid) or 0)))
            if next_recovery_at:
                candidates.append(("quota_recovery", int(next_recovery_at or 0)))
            if next_rescue_at:
                candidates.append(("401_rescue", int(next_rescue_at or 0)))
            candidates = [(kind, ts) for kind, ts in candidates if ts > 0]
            task_stack = [
                {"kind": str(kind), "at": int(ts)}
                for kind, ts in sorted(candidates, key=lambda item: item[1])
            ]
            next_kind, next_ts = ("", 0)
            if candidates:
                next_kind, next_ts = min(candidates, key=lambda item: item[1])
            panels[pid] = {
                "panel_id": pid,
                "panel_name": str(panel.get("name") or pid),
                "next_run_at": int(next_ts or 0),
                "next_run_kind": next_kind,
                "next_big_patrol_at": int(next_run.get(pid) or 0),
                "next_401_run_at": int(next_401.get(pid) or 0),
                "next_frontier_run_at": int(next_frontier.get(pid) or 0),
                "next_discovery_quota_probe_at": int(next_discovery_probe.get(pid) or 0),
                "next_priority_sync_at": int(next_priority_sync.get(pid) or 0),
                "next_recovery_at": int(next_recovery_at or 0),
                "next_401_rescue_at": int(next_rescue_at or 0),
                "401_rescue_due_count": int(rescue_due_count or 0),
                "last_run_at": int(last_run.get(pid) or 0),
                "last_401_run_at": int(last_401.get(pid) or 0),
                "last_frontier_run_at": int(last_frontier.get(pid) or 0),
                "last_discovery_quota_probe_at": int(last_discovery_probe.get(pid) or 0),
                "last_priority_sync_at": int(last_priority_sync.get(pid) or 0),
                "enabled": panel.get("enabled") is not False,
                "big_patrol_enabled": big_patrol_enabled,
                "auto_401_patrol_enabled": auto_401_patrol_enabled,
                "priority_sync_enabled": priority_sync_enabled,
                "discovery_quota_probe_enabled": discovery_quota_probe_enabled,
                "task_stack": task_stack,
            }
        return {"running": running, "jitter": jitter, "panels": panels}

    def _ordered_panels(self, only_enabled=False):
        with self.lock:
            order = list(self.panel_order)
            defs = {pid: dict(self.panel_defs.get(pid) or {}) for pid in order}
            states = {pid: self.states.get(pid) for pid in order}
        items = []
        for pid in order:
            panel = defs.get(pid) or {}
            if only_enabled and panel.get("enabled") is False:
                continue
            state = states.get(pid)
            if state is None:
                continue
            items.append((pid, panel, state))
        total = len(items)
        out = []
        for idx, item in enumerate(items, start=1):
            pid, panel, state = item
            out.append((idx, total, pid, panel, state))
        return out

    def _row_key(self, panel_id, name):
        return f"{panel_id}::{name}"

    def _parse_row_key(self, item):
        if isinstance(item, dict):
            panel_id = str(item.get("panel_id") or "").strip()
            name = str(item.get("name") or "").strip()
            if panel_id and name:
                return panel_id, name
            raw = str(item.get("row_key") or "").strip()
        else:
            raw = str(item or "").strip()
        if "::" in raw:
            panel_id, name = raw.split("::", 1)
            return panel_id.strip(), name.strip()
        return "", raw

    def _group_selected(self, selected_rows):
        groups = {}
        for item in selected_rows or []:
            panel_id, name = self._parse_row_key(item)
            if not name:
                continue
            bucket = groups.setdefault(panel_id, [])
            if name not in bucket:
                bucket.append(name)
        return groups

    def _selected_names_for_panel(self, groups, panel_id):
        if not groups:
            return None
        out = []
        for bucket_id in (panel_id, ""):
            for name in groups.get(bucket_id) or []:
                if name not in out:
                    out.append(name)
        return out

    def _select_target_panels(self, groups, allow_all=True, panel_id=None):
        panels = self._ordered_panels(only_enabled=True)
        if panel_id:
            panels = [item for item in panels if item[2] == panel_id]
            if not panels:
                raise RuntimeError("当前面板不存在或已禁用")
        if not groups:
            return [(idx, total, pid, panel, state, None) for idx, total, pid, panel, state in panels] if allow_all else []
        out = []
        for idx, total, pid, panel, state in panels:
            names = self._selected_names_for_panel(groups, pid)
            if names:
                out.append((idx, total, pid, panel, state, names))
        return out

    def _set_active_panel(self, panel_id, index, total):
        with self.lock:
            self._active_panel_id = str(panel_id or "")
            self._active_panel_index = int(index or 0)
            self._active_panel_total = int(total or 0)

    def _clear_active_panel(self):
        with self.lock:
            self._active_panel_id = ""
            self._active_panel_index = 0
            self._active_panel_total = 0

    def _own_progress_start(self, op, total, label="", message="", extra=None):
        now = time.time()
        with self.lock:
            self.action_progress = {
                "op": str(op or ""),
                "op_label": str(label or op or ""),
                "running": True,
                "total": int(total or 0),
                "done": 0,
                "success": 0,
                "failed": 0,
                "last_name": "",
                "last_error": "",
                "message": str(message or ""),
                "started_at": now,
                "updated_at": now,
                "ended_at": 0.0,
                "eta_seconds": -1,
                "phase": "",
                "phase_index": 0,
                "phase_total": 0,
                "extra": dict(extra or {}),
            }

    def _own_progress_update(self, done=None, message=None, extra=None):
        now = time.time()
        with self.lock:
            p = self.action_progress
            if done is not None:
                p["done"] = int(done)
            if message is not None:
                p["message"] = str(message)
            if extra:
                ex = p.get("extra")
                if not isinstance(ex, dict):
                    ex = {}
                    p["extra"] = ex
                ex.update(extra)
            p["updated_at"] = now
            total = int(p.get("total") or 0)
            current_done = int(p.get("done") or 0)
            elapsed = now - float(p.get("started_at") or now)
            if total > 0 and current_done > 0 and total > current_done and elapsed > 0:
                p["eta_seconds"] = round((total - current_done) / (current_done / elapsed), 1)
            elif total > 0 and current_done >= total:
                p["eta_seconds"] = 0

    def _own_progress_finish(self, message=""):
        now = time.time()
        with self.lock:
            p = self.action_progress
            p["running"] = False
            p["message"] = str(message or "")
            p["updated_at"] = now
            p["ended_at"] = now
            p["eta_seconds"] = 0

    def progress_snapshot(self):
        with self.lock:
            panel_id = self._active_panel_id
            panel_index = self._active_panel_index
            panel_total = self._active_panel_total
            panel = dict(self.panel_defs.get(panel_id) or {})
            state = self.states.get(panel_id)
            own = dict(self.action_progress)
            own["extra"] = dict(own.get("extra") or {})
        if state is not None:
            snap = state.progress_snapshot()
            if snap.get("op"):
                extra = dict(snap.get("extra") or {})
                extra["panel_name"] = panel.get("name") or panel_id
                extra["panel_index"] = panel_index
                extra["panel_total"] = panel_total
                snap["extra"] = extra
                label = str(snap.get("op_label") or snap.get("op") or "处理中")
                if panel_total > 1:
                    snap["op_label"] = f"{label} [{panel.get('name') or panel_id} {panel_index}/{panel_total}]"
                elif panel.get("name"):
                    snap["op_label"] = f"{label} [{panel.get('name')}]"
                return snap
        return own

    def _public_config(self):
        with self.lock:
            first = self.panel_defs.get(self.panel_order[0]) if self.panel_order else None
            cfg = dict(self.conf)
        a401 = str(cfg.get("auto_action_401") or "仅标记").strip().lower()
        aq = str(cfg.get("auto_action_quota") or "关闭").strip().lower()
        panels = []
        raw_panels = cfg.get("panels")
        if isinstance(raw_panels, list):
            for item in raw_panels:
                if isinstance(item, dict):
                    panels.append(dict(item))
        pub = {
            "base_url": str((first or {}).get("base_url") or cfg.get("base_url") or "").strip(),
            "token": str((first or {}).get("token") or cfg.get("token") or cfg.get("cpa_password") or "").strip(),
            "auto_enabled": bool(cfg.get("auto_enabled")),
            "target_type": str(cfg.get("target_type") or self.ns["DEFAULT_TARGET_TYPE"]).strip().lower(),
            "provider": str(cfg.get("provider") or "").strip().lower(),
            "workers": _i(cfg.get("workers"), self.ns["DEFAULT_WORKERS"], 1, 600),
            "quota_workers": _i(cfg.get("quota_workers"), self.ns["DEFAULT_QUOTA_WORKERS"], 1, 600),
            "delete_workers": _i(cfg.get("delete_workers"), self.ns["DEFAULT_DELETE_WORKERS"], 1, 300),
            "close_workers": _i(cfg.get("close_workers"), self.ns["DEFAULT_CLOSE_WORKERS"], 1, 300),
            "enable_workers": _i(cfg.get("enable_workers"), self.ns["DEFAULT_ENABLE_WORKERS"], 1, 300),
            "timeout": _i(cfg.get("timeout"), self.ns["DEFAULT_TIMEOUT"], 3, 120),
            "retries": _i(cfg.get("retries"), self.ns["DEFAULT_RETRIES"], 0, 5),
            "weekly_quota_threshold": _i(cfg.get("weekly_quota_threshold"), self.ns["DEFAULT_QUOTA_THRESHOLD"], 0, 100),
            "primary_quota_threshold": _i(cfg.get("primary_quota_threshold"), self.ns["DEFAULT_QUOTA_THRESHOLD"], 0, 100),
            "chatgpt_account_id": str(cfg.get("chatgpt_account_id") or "").strip(),
            "auto_check_interval_minutes": _i(cfg.get("auto_interval_minutes"), 30, 1, 1440),
            "auto_quota_check_interval_minutes": _i(cfg.get("auto_quota_check_interval_minutes") or cfg.get("quota_check_interval_minutes"), DEFAULT_AUTO_QUOTA_CHECK_INTERVAL_MINUTES, 1, 10080),
            "auto_problem_credentials_interval_minutes": _i(cfg.get("auto_problem_credentials_interval_minutes"), DEFAULT_PROBLEM_CREDENTIAL_INTERVAL_MINUTES, 1, 24 * 60),
            "auto_discovery_quota_probe_enabled": _b(cfg.get("auto_discovery_quota_probe_enabled", DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_ENABLED)),
            "auto_discovery_quota_probe_interval_minutes": _i(cfg.get("auto_discovery_quota_probe_interval_minutes"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_INTERVAL_MINUTES, 60, 30 * 24 * 60),
            "auto_discovery_quota_probe_limit": _i(cfg.get("auto_discovery_quota_probe_limit"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_LIMIT, 1, 100),
            "auto_discovery_quota_probe_workers": _i(cfg.get("auto_discovery_quota_probe_workers"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_WORKERS, 1, 5),
            "auto_discovery_quota_probe_min_age_hours": _i(cfg.get("auto_discovery_quota_probe_min_age_hours"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_AGE_HOURS, 0, 24 * 30),
            "auto_discovery_quota_probe_retry_hours": _i(cfg.get("auto_discovery_quota_probe_retry_hours"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_RETRY_HOURS, 1, 24 * 30),
            "auto_discovery_quota_probe_min_cooldown_days": _i(cfg.get("auto_discovery_quota_probe_min_cooldown_days"), DEFAULT_AUTO_DISCOVERY_QUOTA_PROBE_MIN_COOLDOWN_DAYS, 0, 365),
            "auto_big_patrol_enabled": _b(cfg.get("auto_big_patrol_enabled", DEFAULT_AUTO_BIG_PATROL_ENABLED)),
            "auto_401_patrol_enabled": _b(cfg.get("auto_401_patrol_enabled", DEFAULT_AUTO_401_PATROL_ENABLED)),
            "auto_priority_sync_enabled": _b(cfg.get("auto_priority_sync_enabled", DEFAULT_AUTO_PRIORITY_SYNC_ENABLED)),
            "auto_priority_sync_hour": _i(cfg.get("auto_priority_sync_hour"), AUTO_PRIORITY_SYNC_HOUR, 0, 23),
            "auto_priority_sync_minute": _i(cfg.get("auto_priority_sync_minute"), AUTO_PRIORITY_SYNC_MINUTE, 0, 59),
            "priority_reset_window_minutes": _normalize_priority_reset_window_minutes(cfg.get("priority_reset_window_minutes")),
            "priority_write_limit_enabled": _b(cfg.get("priority_write_limit_enabled", DEFAULT_PRIORITY_WRITE_LIMIT_ENABLED)),
            "priority_write_limit_per_day": _i(cfg.get("priority_write_limit_per_day"), DEFAULT_PRIORITY_WRITE_LIMIT_PER_DAY, 0, 100),
            "priority_write_limit_window_hours": _i(cfg.get("priority_write_limit_window_hours"), DEFAULT_PRIORITY_WRITE_LIMIT_WINDOW_HOURS, 1, 24 * 30),
            "risk_guard_enabled": _b(cfg.get("risk_guard_enabled", DEFAULT_RISK_GUARD_ENABLED)),
            "risk_guard_touch_limit_per_day": _i(cfg.get("risk_guard_touch_limit_per_day"), DEFAULT_RISK_GUARD_TOUCH_LIMIT_PER_DAY, 0, 100),
            "risk_guard_touch_window_hours": _i(cfg.get("risk_guard_touch_window_hours"), DEFAULT_RISK_GUARD_TOUCH_WINDOW_HOURS, 1, 24 * 30),
            "risk_guard_circuit_min_checked": _i(cfg.get("risk_guard_circuit_min_checked"), DEFAULT_RISK_GUARD_CIRCUIT_MIN_CHECKED, 1, 100000),
            "risk_guard_degrade_ratio_percent": _i(cfg.get("risk_guard_degrade_ratio_percent"), DEFAULT_RISK_GUARD_DEGRADE_RATIO_PERCENT, 1, 100),
            "risk_guard_circuit_ratio_percent": _i(cfg.get("risk_guard_circuit_ratio_percent"), DEFAULT_RISK_GUARD_CIRCUIT_RATIO_PERCENT, 1, 100),
            "risk_guard_cooldown_minutes": _i(cfg.get("risk_guard_cooldown_minutes"), DEFAULT_RISK_GUARD_COOLDOWN_MINUTES, 1, 24 * 60),
            "risk_guard_degraded_discovery_limit": _i(cfg.get("risk_guard_degraded_discovery_limit"), DEFAULT_RISK_GUARD_DEGRADED_DISCOVERY_LIMIT, 1, 100),
            "risk_guard_degraded_workers": _i(cfg.get("risk_guard_degraded_workers"), DEFAULT_RISK_GUARD_DEGRADED_WORKERS, 1, 5),
            "risk_guard_quarantine_days": _i(cfg.get("risk_guard_quarantine_days"), DEFAULT_RISK_GUARD_QUARANTINE_DAYS, 0, 365),
            "risk_guard_canary_enabled": _b(cfg.get("risk_guard_canary_enabled", DEFAULT_RISK_GUARD_CANARY_ENABLED)),
            "risk_guard_canary_size": _i(cfg.get("risk_guard_canary_size"), DEFAULT_RISK_GUARD_CANARY_SIZE, 1, 100),
            "risk_guard_canary_min_candidates": _i(cfg.get("risk_guard_canary_min_candidates"), DEFAULT_RISK_GUARD_CANARY_MIN_CANDIDATES, 1, 100000),
            "risk_guard_canary_bad_ratio_percent": _i(cfg.get("risk_guard_canary_bad_ratio_percent"), DEFAULT_RISK_GUARD_CANARY_BAD_RATIO_PERCENT, 1, 100),
            "auto_task_jitter_enabled": _b(cfg.get("auto_task_jitter_enabled", DEFAULT_AUTO_TASK_JITTER_ENABLED)),
            "auto_task_jitter_min_seconds": _i(cfg.get("auto_task_jitter_min_seconds"), DEFAULT_AUTO_TASK_JITTER_MIN_SECONDS, 0, 24 * 60 * 60),
            "auto_task_jitter_max_seconds": _i(cfg.get("auto_task_jitter_max_seconds"), DEFAULT_AUTO_TASK_JITTER_MAX_SECONDS, 0, 24 * 60 * 60),
            "priority_adaptive_rotation_enabled": _b(cfg.get("priority_adaptive_rotation_enabled", DEFAULT_PRIORITY_ADAPTIVE_ROTATION_ENABLED)),
            "priority_rotation_bucket_min_size": _i(cfg.get("priority_rotation_bucket_min_size"), DEFAULT_PRIORITY_ROTATION_BUCKET_MIN_SIZE, 1, 10000),
            "priority_rotation_bucket_max_size": _i(cfg.get("priority_rotation_bucket_max_size"), DEFAULT_PRIORITY_ROTATION_BUCKET_MAX_SIZE, 1, 10000),
            "priority_rotation_target_buckets": _i(cfg.get("priority_rotation_target_buckets"), DEFAULT_PRIORITY_ROTATION_TARGET_BUCKETS, 1, 1000),
            "priority_discovery_injection_enabled": _b(cfg.get("priority_discovery_injection_enabled", DEFAULT_PRIORITY_DISCOVERY_INJECTION_ENABLED)),
            "priority_discovery_injection_ratio_percent": _i(cfg.get("priority_discovery_injection_ratio_percent"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_RATIO_PERCENT, 0, 100),
            "priority_discovery_injection_min_per_bucket": _i(cfg.get("priority_discovery_injection_min_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_MIN_PER_BUCKET, 0, 1000),
            "priority_discovery_injection_max_per_bucket": _i(cfg.get("priority_discovery_injection_max_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_MAX_PER_BUCKET, 0, 1000),
            "priority_discovery_injection_slots_per_bucket": _i(cfg.get("priority_discovery_injection_slots_per_bucket"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_SLOTS_PER_BUCKET, 1, 16),
            "priority_discovery_injection_rotation_days": _i(cfg.get("priority_discovery_injection_rotation_days"), DEFAULT_PRIORITY_DISCOVERY_INJECTION_ROTATION_DAYS, 1, 365),
            "priority_discovery_cooldown_enabled": _b(cfg.get("priority_discovery_cooldown_enabled", DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_ENABLED)),
            "priority_discovery_cooldown_after_hours": _i(cfg.get("priority_discovery_cooldown_after_hours"), DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_AFTER_HOURS, 1, 24 * 30),
            "priority_discovery_cooldown_max_days": _i(cfg.get("priority_discovery_cooldown_max_days"), DEFAULT_PRIORITY_DISCOVERY_COOLDOWN_MAX_DAYS, 0, 365),
            "auto_401_action": "mark",
            "auto_quota_action": "mark" if not QUOTA_CHECKS_ENABLED else ("delete" if aq in ("delete", "del", "remove", "删除") else ("mark" if aq in ("mark", "only_mark", "仅标记") else "close")),
            "auto_allow_closed_scan": bool(cfg.get("auto_allow_scan_closed", False)),
            "auto_keep_active_count": _i(cfg.get("auto_keep_active_count"), 0, 0, 99999),
            "auto_recover_quota_reset": False if not QUOTA_CHECKS_ENABLED else bool(cfg.get("auto_recover_quota_reset", False)),
            "panels": panels,
        }
        return pub


    def delete_stats_snapshot(self):
        with self.lock:
            panel_defs = {str(pid): dict(panel or {}) for pid, panel in self.panel_defs.items()}
        return _collect_401_stats(self.delete_history_path, _review_401_path(self.config_path), panel_defs=panel_defs)

    def review_401_entries(self, panel_id=None, reason_kind=None):
        with self.lock:
            panel_defs = {str(pid): dict(panel or {}) for pid, panel in self.panel_defs.items()}
        return _collect_401_review_entries(
            _review_401_path(self.config_path),
            panel_defs=panel_defs,
            panel_id=panel_id or "",
            reason_kind=reason_kind or "",
        )

    def review_401_export_payload(self, panel_id=None, reason_kind=None):
        with self.lock:
            panel_defs = {str(pid): dict(panel or {}) for pid, panel in self.panel_defs.items()}
        target_panel_id = str(panel_id or "").strip()
        target_reason_kind = _normalize_401_reason_kind(reason_kind) if str(reason_kind or "").strip() else ""
        panel = panel_defs.get(target_panel_id) or {}
        entries = _collect_401_review_entries(
            _review_401_path(self.config_path),
            panel_defs=panel_defs,
            panel_id=target_panel_id,
            reason_kind=target_reason_kind,
        )
        return {
            "exported_at": _now_ts(),
            "panel_id": target_panel_id,
            "panel_name": str(panel.get("name") or target_panel_id or "全部面板").strip(),
            "reason_kind": target_reason_kind,
            "reason_label": REVIEW_401_REASON_LABELS.get(target_reason_kind, "全部401核查"),
            "count": len(entries),
            "entries": entries,
        }

    def quota_stats_snapshot(self, now_ts=None):
        now_ts = float(now_ts or time.time())
        global_bucket = _empty_quota_bucket()
        panels = {}
        for _, _, pid, panel, state in self._ordered_panels():
            bucket = state.credential_db.quota_summary(pid, now_ts=int(now_ts), grace_seconds=AUTO_QUOTA_RESET_GRACE_SECONDS)
            bucket["panel_id"] = pid
            bucket["panel_name"] = str(panel.get("name") or pid)
            panels[pid] = bucket
            _merge_quota_bucket(global_bucket, bucket)
            next_reset = int(bucket.get("next_reset_at") or 0)
            next_recovery = int(bucket.get("next_recovery_at") or 0)
            if next_reset and (not global_bucket.get("next_reset_at") or next_reset < global_bucket.get("next_reset_at")):
                global_bucket["next_reset_at"] = next_reset
            if next_recovery and (not global_bucket.get("next_recovery_at") or next_recovery < global_bucket.get("next_recovery_at")):
                global_bucket["next_recovery_at"] = next_recovery
            global_bucket["auto_recover_enabled"] = global_bucket.get("auto_recover_enabled") or bool(bucket.get("auto_recover_enabled"))
        return {"updated_at": int(now_ts), "global": global_bucket, "panels": panels}

    def priority_stats_snapshot(self):
        keys = ("d0", "d1", "d2", "d3", "d4", "d5", "d6", "reset_at_missing", "reset_at_missing_injected", "discovery_cooldown", "quota_exhausted", "invalid_401", "tracked")
        global_counts = {key: 0 for key in keys}
        panels = {}
        for _, _, pid, panel, state in self._ordered_panels():
            counts = {key: 0 for key in keys}
            for row in state.credential_db.state_map(pid).values():
                if not bool((row or {}).get("present_remote")):
                    continue
                raw_group = str((row or {}).get("priority_group") or "").strip()
                injected_bucket = _priority_injected_bucket_from_value(raw_group, (row or {}).get("priority_desired"))
                group = injected_bucket or raw_group
                if injected_bucket:
                    counts["reset_at_missing_injected"] += 1
                    cooldown_days = _priority_discovery_cooldown_days(
                        {**(row or {}), "previous_discovery_bucket": injected_bucket},
                        state.conf,
                    )
                    if cooldown_days > 0:
                        counts["discovery_cooldown"] += 1
                if group in counts:
                    counts[group] += 1
            counts["tracked"] = sum(int(counts.get(key) or 0) for key in ("d0", "d1", "d2", "d3", "d4", "d5", "d6", "reset_at_missing", "quota_exhausted", "invalid_401"))
            counts["panel_id"] = pid
            counts["panel_name"] = str(panel.get("name") or pid)
            panels[pid] = counts
            for key in global_counts:
                global_counts[key] += int(counts.get(key) or 0)
        global_counts["panel_id"] = ""
        global_counts["panel_name"] = "全部面板"
        return {"updated_at": _now_ts(), "global": global_counts, "panels": panels}

    def credential_db_snapshot(self):
        global_summary = {
            "db_path": "",
            "total": 0,
            "present_remote": 0,
            "missing_remote": 0,
            "enabled": 0,
            "standby": 0,
            "invalid_401": 0,
            "quota_exhausted": 0,
            "usage_missing": 0,
            "panels": 0,
        }
        panels = {}
        for _, _, pid, panel, state in self._ordered_panels():
            item = state.credential_db_summary()
            item["panel_name"] = str(panel.get("name") or pid)
            panels[pid] = item
            global_summary["db_path"] = global_summary["db_path"] or str(item.get("db_path") or "")
            global_summary["total"] += int(item.get("total") or 0)
            global_summary["present_remote"] += int(item.get("present_remote") or 0)
            global_summary["missing_remote"] += int(item.get("missing_remote") or 0)
            global_summary["enabled"] += int(item.get("enabled") or 0)
            global_summary["standby"] += int(item.get("standby") or 0)
            global_summary["invalid_401"] += int(item.get("invalid_401") or 0)
            global_summary["quota_exhausted"] += int(item.get("quota_exhausted") or 0)
            global_summary["usage_missing"] += int(item.get("usage_missing") or 0)
            global_summary["panels"] += 1
        return {"global": global_summary, "panels": panels}

    def email_stats_snapshot(self, force=False):
        now_ts = _now_ts()
        path = str(self.email_stats_path)
        with EMAIL_STATS_LOCK:
            cached = _read_email_stats_cache(path)
            cached_at = _i(cached.get("updated_at"), 0, 0, 10 ** 10) if isinstance(cached, dict) else 0
            if (
                not force
                and isinstance(cached, dict)
                and cached.get("version") == EMAIL_STATS_SCHEMA_VERSION
                and cached_at > 0
                and now_ts - cached_at < EMAIL_STATS_REFRESH_INTERVAL_SECONDS
            ):
                cached["next_refresh_at"] = int(cached_at + EMAIL_STATS_REFRESH_INTERVAL_SECONDS)
                cached["refresh_interval_seconds"] = EMAIL_STATS_REFRESH_INTERVAL_SECONDS
                return cached
            panel_rows = {}
            panel_names = {}
            for _, _, pid, panel, state in self._ordered_panels():
                panel_names[pid] = str(panel.get("name") or pid)
                try:
                    panel_rows[pid] = list(state.credential_db.state_map(pid).values())
                except Exception:
                    panel_rows[pid] = []
            payload = _build_email_stats_from_panel_rows(panel_rows, panel_names=panel_names, now_ts=now_ts)
            payload["cache_path"] = path
            try:
                _write_email_stats_cache(path, payload)
            except Exception as exc:
                payload["cache_write_error"] = str(exc)
            return payload

    def risk_guard_snapshot(self):
        panels = {}
        circuit_open = False
        degraded = False
        next_until = 0
        reasons = []
        enabled = False
        canary_enabled = False
        canary_size = 0
        for _, _, pid, panel, state in self._ordered_panels():
            snap = state._risk_guard_snapshot()
            snap["panel_id"] = pid
            snap["panel_name"] = str(panel.get("name") or pid)
            panels[pid] = snap
            enabled = enabled or bool(snap.get("enabled"))
            canary_enabled = canary_enabled or bool(snap.get("canary_enabled"))
            canary_size = max(canary_size, int(snap.get("canary_size") or 0))
            circuit_open = circuit_open or bool(snap.get("circuit_open"))
            degraded = degraded or bool(snap.get("degraded"))
            for key in ("circuit_until", "degraded_until"):
                ts = int(snap.get(key) or 0)
                if ts and (not next_until or ts < next_until):
                    next_until = ts
            if snap.get("reason"):
                reasons.append(f"{snap.get('panel_name')}: {snap.get('reason')}")
        return {
            "enabled": enabled,
            "circuit_open": circuit_open,
            "degraded": degraded,
            "next_until": next_until,
            "reason": "；".join(reasons[:3]),
            "canary_enabled": canary_enabled,
            "canary_size": canary_size,
            "panels": panels,
        }

    def snapshot(self):
        rows = []
        summary = {
            "total": 0,
            "active": 0,
            "unknown": 0,
            "closed": 0,
            "standby": 0,
            "invalid_401": 0,
            "invalid_quota": 0,
            "panels": 0,
        }
        for _, _, pid, panel, state in self._ordered_panels():
            snap = state.snapshot()
            panel_name = str(panel.get("name") or pid)
            summary["panels"] += 1
            child_summary = snap.get("summary") or {}
            for key in ("total", "active", "unknown", "closed", "standby", "invalid_401", "invalid_quota"):
                summary[key] += int(child_summary.get(key) or 0)
            for row in snap.get("rows") or []:
                name = str(row.get("name") or "").strip()
                rows.append({
                    **row,
                    "panel_id": pid,
                    "panel_name": panel_name,
                    "row_key": self._row_key(pid, name),
                })
        rows.sort(key=lambda item: (str(item.get("panel_name") or "").lower(), str(item.get("name") or "").lower()))
        return {
            "rows": rows,
            "summary": summary,
            "auto": {
                "running": self.auto_running,
                "status": self.auto_status,
                "last_summary": dict(self.auto_last or {}),
                "risk_guard": self.risk_guard_snapshot(),
            },
            "auto_schedule": self.auto_schedule_snapshot(),
            "config": self._public_config(),
            "deletion_stats": self.delete_stats_snapshot(),
            "quota_stats": self.quota_stats_snapshot(),
            "priority_stats": self.priority_stats_snapshot(),
            "credential_db": self.credential_db_snapshot(),
            "email_stats": self.email_stats_snapshot(),
        }

    def refresh(self, panel_id=None):
        panels = self._ordered_panels(only_enabled=True)
        if panel_id:
            panels = [item for item in panels if item[2] == panel_id]
        if not panels:
            raise RuntimeError("请至少配置一个可用的 CPA 面板")
        loaded = 0
        try:
            for idx, total, pid, panel, state in panels:
                self._set_active_panel(pid, idx, total)
                loaded += int(state.refresh().get("loaded") or 0)
        finally:
            self._clear_active_panel()
        return {"loaded": loaded, "panels": len(panels)}

    def check401(self, selected_rows=None, panel_id=None):
        panels = self._select_target_panels(self._group_selected(selected_rows), allow_all=True, panel_id=panel_id)
        if not panels:
            return {"checked": 0, "invalid_401": 0}
        checked = invalid = 0
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.check401(names)
                checked += int(result.get("checked") or 0)
                invalid += int(result.get("invalid_401") or 0)
        finally:
            self._clear_active_panel()
        return {"checked": checked, "invalid_401": invalid}

    def check_quota(self, selected_rows=None, panel_id=None):
        panels = self._select_target_panels(self._group_selected(selected_rows), allow_all=True, panel_id=panel_id)
        if not panels:
            return {"checked": 0, "invalid_quota": 0, "quota_disabled": True, "message": QUOTA_CHECKS_DISABLED_MESSAGE}
        checked = invalid = 0
        quota_disabled = False
        message = ""
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.check_quota(names)
                checked += int(result.get("checked") or 0)
                invalid += int(result.get("invalid_quota") or 0)
                quota_disabled = quota_disabled or bool(result.get("quota_disabled"))
                message = message or str(result.get("message") or "")
        finally:
            self._clear_active_panel()
        return {"checked": checked, "invalid_quota": invalid, "quota_disabled": quota_disabled, "message": message or QUOTA_CHECKS_DISABLED_MESSAGE}

    def check_all(self, selected_rows=None, panel_id=None):
        panels = self._select_target_panels(self._group_selected(selected_rows), allow_all=True, panel_id=panel_id)
        if not panels:
            return {"checked": 0, "invalid_401": 0, "invalid_quota": 0}
        checked = invalid_401 = invalid_quota = 0
        quota_disabled = False
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.check_all(names)
                checked += int(result.get("checked") or 0)
                invalid_401 += int(result.get("invalid_401") or 0)
                invalid_quota += int(result.get("invalid_quota") or 0)
                quota_disabled = quota_disabled or bool(result.get("quota_disabled"))
        finally:
            self._clear_active_panel()
        return {"checked": checked, "invalid_401": invalid_401, "invalid_quota": invalid_quota, "quota_disabled": quota_disabled}

    @staticmethod
    def _empty_frontier_quota_totals():
        return {
            "selected": 0,
            "checked": 0,
            "problem_total": 0,
            "invalid_401": 0,
            "handled_401": 0,
            "invalid_quota": 0,
            "priority_updated": 0,
            "quota_action": "mark",
            "quota_closed": 0,
            "quota_deleted": 0,
            "handled_quota": 0,
            "other_problem": 0,
            "error_count": 0,
            "panels": 0,
            "failed_panels": 0,
            "panel_results": [],
            "errors": [],
        }

    @staticmethod
    def _frontier_panel_tuple(item):
        idx, total, pid, panel, state = item[:5]
        return idx, total, str(pid or "").strip(), panel or {}, state

    def _merge_frontier_quota_result(self, totals, result):
        result = result or {}
        for key in (
            "selected",
            "checked",
            "invalid_401",
            "handled_401",
            "invalid_quota",
            "priority_updated",
            "quota_closed",
            "quota_deleted",
            "handled_quota",
            "other_problem",
        ):
            totals[key] += int(result.get(key) or 0)
        totals["problem_total"] += int(result.get("problem_total") or result.get("selected") or 0)
        result_errors = list(result.get("errors") or [])
        totals["error_count"] += int(result.get("error_count") or 0) + len(result_errors)
        totals["errors"].extend(str(x) for x in result_errors if str(x or "").strip())
        mode = str(result.get("quota_action") or "").strip()
        if mode:
            if not totals.get("quota_action") or totals.get("quota_action") == "mark":
                totals["quota_action"] = mode
            elif totals.get("quota_action") != mode:
                totals["quota_action"] = "mixed"

    def _run_frontier_quota_panel(self, panel_item, limit=None, reschedule_mode="never"):
        idx, total, pid, panel, state = self._frontier_panel_tuple(panel_item)
        panel_name = str(panel.get("name") or pid).strip() or pid
        started_at = time.time()
        try:
            result = state.frontier_quota_check(limit=limit)
            record = {
                "panel_id": pid,
                "panel_name": panel_name,
                "ok": True,
                "trigger": "frontier_quota",
                "summary": result,
                "duration_seconds": round(time.time() - started_at, 3),
            }
        except Exception as exc:
            record = {
                "panel_id": pid,
                "panel_name": panel_name,
                "ok": False,
                "trigger": "frontier_quota",
                "error": str(exc),
                "duration_seconds": round(time.time() - started_at, 3),
            }
        finally:
            should_reschedule = False
            with self.lock:
                if reschedule_mode == "always":
                    should_reschedule = True
                elif reschedule_mode == "if_auto_running" and self.auto_running:
                    should_reschedule = True
                if should_reschedule:
                    run_at = time.time()
                    self._auto_last_frontier_run_at[pid] = run_at
                    self._auto_next_frontier_run[pid] = self._schedule_next_frontier_locked(panel, run_at)
        return record

    def _run_frontier_quota_panels_concurrent(self, panels, limit=None, reschedule_mode="never", source="manual"):
        panels = list(panels or [])
        totals = self._empty_frontier_quota_totals()
        totals["panels"] = len(panels)
        if not panels:
            return totals

        max_workers = max(1, min(len(panels), 8))
        label = "有问题凭证并发处理"
        print(
            f"[cliproxy-web {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "
            f"有问题凭证并发处理开始: panels={len(panels)} workers={max_workers} source={source}",
            flush=True,
        )
        self._own_progress_start(
            "frontier_quota",
            len(panels),
            label=label,
            message=f"正在并发处理 {len(panels)} 个面板...",
            extra={"panel_workers": max_workers, "source": source},
        )
        completed = 0
        panel_results = []
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
                future_map = {
                    pool.submit(self._run_frontier_quota_panel, item, limit, reschedule_mode): self._frontier_panel_tuple(item)
                    for item in panels
                }
                for fut in concurrent.futures.as_completed(future_map):
                    idx, total, pid, panel, _state = future_map[fut]
                    panel_name = str(panel.get("name") or pid).strip() or pid
                    try:
                        record = fut.result()
                    except Exception as exc:
                        record = {
                            "panel_id": pid,
                            "panel_name": panel_name,
                            "ok": False,
                            "trigger": "frontier_quota",
                            "error": str(exc),
                        }
                    panel_results.append(record)
                    if record.get("ok"):
                        self._merge_frontier_quota_result(totals, record.get("summary") or {})
                    else:
                        totals["failed_panels"] += 1
                        totals["error_count"] += 1
                        err = f"{record.get('panel_name') or record.get('panel_id')}: {record.get('error') or 'unknown error'}"
                        totals["errors"].append(err)
                    completed += 1
                    with self.lock:
                        p = self.action_progress
                        p["done"] = completed
                        p["success"] = len([x for x in panel_results if x.get("ok")])
                        p["failed"] = len([x for x in panel_results if not x.get("ok")])
                    self._own_progress_update(
                        done=completed,
                        message=f"有问题凭证并发处理中: 已完成 {completed}/{len(panels)}，刚完成 {record.get('panel_name') or record.get('panel_id')}",
                        extra={
                            "problem_total": totals.get("problem_total", 0),
                            "invalid_401": totals.get("invalid_401", 0),
                            "invalid_quota": totals.get("invalid_quota", 0),
                            "failed_panels": totals.get("failed_panels", 0),
                        },
                    )
        finally:
            panel_results.sort(key=lambda item: str(item.get("panel_id") or ""))
            totals["panel_results"] = panel_results
            if not totals.get("quota_action"):
                totals["quota_action"] = "mark"
            self._own_progress_finish(
                f"有问题凭证并发处理完成: 面板={len(panels)} 失败面板={totals.get('failed_panels', 0)} "
                f"发现={totals.get('problem_total', 0)} 401={totals.get('invalid_401', 0)} 额度={totals.get('invalid_quota', 0)}"
            )
            print(
                f"[cliproxy-web {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "
                f"有问题凭证并发处理完成: panels={len(panels)} failed={totals.get('failed_panels', 0)} "
                f"problem={totals.get('problem_total', 0)} bad401={totals.get('invalid_401', 0)} "
                f"quota={totals.get('invalid_quota', 0)} priority_updated={totals.get('priority_updated', 0)}",
                flush=True,
            )
        return totals

    def frontier_quota_check(self, limit=None, panel_id=None):
        panels = self._select_target_panels({}, allow_all=True, panel_id=panel_id)
        if not panels:
            return self._empty_frontier_quota_totals()
        return self._run_frontier_quota_panels_concurrent(
            panels,
            limit=limit,
            reschedule_mode="if_auto_running",
            source="manual",
        )

    def quota_recheck_due(self, limit=500, panel_id=None):
        panels = self._select_target_panels({}, allow_all=True, panel_id=panel_id)
        if not panels:
            return {"selected": 0, "checked": 0, "recovered": 0, "still_quota": 0, "priority_updated": 0, "error_count": 0}
        totals = {"selected": 0, "checked": 0, "recovered": 0, "still_quota": 0, "priority_updated": 0, "error_count": 0}
        try:
            for idx, total, pid, panel, state, _ in panels:
                self._set_active_panel(pid, idx, total)
                result = state.quota_recheck_due(limit=limit)
                totals["selected"] += int(result.get("selected") or 0)
                totals["checked"] += int(result.get("checked") or 0)
                totals["recovered"] += int(result.get("recovered") or 0)
                totals["still_quota"] += int(result.get("still_quota") or 0)
                totals["priority_updated"] += int(result.get("priority_updated") or 0)
                totals["error_count"] += len(result.get("errors") or [])
        finally:
            self._clear_active_panel()
        return totals

    def discovery_quota_probe(self, limit=None, panel_id=None):
        panels = self._select_target_panels({}, allow_all=True, panel_id=panel_id)
        if not panels:
            return {
                "selected": 0,
                "checked": 0,
                "reset_found": 0,
                "invalid_quota": 0,
                "priority_updated": 0,
                "skipped_runtime": 0,
                "quota_disabled": not QUOTA_CHECKS_ENABLED,
                "error_count": 0,
                "panel_results": [],
            }
        totals = {
            "selected": 0,
            "checked": 0,
            "reset_found": 0,
            "invalid_quota": 0,
            "priority_updated": 0,
            "skipped_runtime": 0,
            "quota_disabled": False,
            "error_count": 0,
        }
        panel_results = []
        try:
            for idx, total, pid, panel, state, _ in panels:
                self._set_active_panel(pid, idx, total)
                try:
                    result = state.discovery_quota_probe(limit=limit)
                    panel_results.append({
                        "panel_id": pid,
                        "panel_name": panel.get("name") or pid,
                        "ok": True,
                        "summary": result,
                    })
                    totals["selected"] += int(result.get("selected") or 0)
                    totals["checked"] += int(result.get("checked") or 0)
                    totals["reset_found"] += int(result.get("reset_found") or 0)
                    totals["invalid_quota"] += int(result.get("invalid_quota") or 0)
                    totals["priority_updated"] += int(result.get("priority_updated") or 0)
                    totals["skipped_runtime"] += int(result.get("skipped_runtime") or 0)
                    totals["quota_disabled"] = totals["quota_disabled"] or bool(result.get("quota_disabled"))
                    totals["error_count"] += len(result.get("errors") or [])
                    with self.lock:
                        if self.auto_running:
                            run_at = time.time()
                            self._auto_last_discovery_quota_probe_at[pid] = run_at
                            self._auto_next_discovery_quota_probe_run[pid] = self._schedule_next_discovery_probe_locked(panel, run_at)
                except Exception as exc:
                    totals["error_count"] += 1
                    panel_results.append({
                        "panel_id": pid,
                        "panel_name": panel.get("name") or pid,
                        "ok": False,
                        "error": str(exc),
                    })
        finally:
            self._clear_active_panel()
        return {**totals, "panel_results": panel_results}

    def rescue_401_queue(self, force=False, limit=None, panel_id=None):
        panels = self._select_target_panels({}, allow_all=True, panel_id=panel_id)
        if not panels:
            return {
                "candidates": 0,
                "checked": 0,
                "recovered": 0,
                "archived": 0,
                "retry_later": 0,
                "ambiguous": 0,
                "missing_remote": 0,
                "backup_failed": 0,
                "delete_failed": 0,
                "error_count": 0,
                "panel_results": [],
            }
        totals = {
            "candidates": 0,
            "checked": 0,
            "recovered": 0,
            "archived": 0,
            "retry_later": 0,
            "ambiguous": 0,
            "missing_remote": 0,
            "backup_failed": 0,
            "delete_failed": 0,
            "error_count": 0,
        }
        panel_results = []
        try:
            for idx, total, pid, panel, state, _ in panels:
                self._set_active_panel(pid, idx, total)
                try:
                    result = state.rescue_401_queue(force=force, limit=limit, track_progress=True)
                    panel_results.append({
                        "panel_id": pid,
                        "panel_name": panel.get("name") or pid,
                        "ok": True,
                        "summary": result,
                    })
                    for key in totals:
                        if key != "error_count":
                            totals[key] += int(result.get(key) or 0)
                except Exception as exc:
                    totals["error_count"] += 1
                    panel_results.append({
                        "panel_id": pid,
                        "panel_name": panel.get("name") or pid,
                        "ok": False,
                        "error": str(exc),
                    })
        finally:
            self._clear_active_panel()
        return {**totals, "panel_results": panel_results}

    def close(self, selected_rows, track_progress=False, panel_id=None):
        groups = self._group_selected(selected_rows)
        panels = self._select_target_panels(groups, allow_all=False, panel_id=panel_id)
        if not panels:
            return {"selected": 0, "success": 0, "failed": 0, "ok_names": [], "ok_keys": []}
        selected = success = failed = 0
        ok_names = []
        ok_keys = []
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.close(names, track_progress=track_progress)
                selected += int(result.get("selected") or 0)
                success += int(result.get("success") or 0)
                failed += int(result.get("failed") or 0)
                for name in result.get("ok_names") or []:
                    ok_names.append(name)
                    ok_keys.append(self._row_key(pid, name))
        finally:
            self._clear_active_panel()
        return {"selected": selected, "success": success, "failed": failed, "ok_names": ok_names, "ok_keys": ok_keys}

    def recover(self, selected_rows, drop_standby=False, panel_id=None):
        groups = self._group_selected(selected_rows)
        panels = self._select_target_panels(groups, allow_all=False, panel_id=panel_id)
        if not panels:
            return {"selected": 0, "success": 0, "failed": 0, "ok_names": [], "ok_keys": []}
        selected = success = failed = 0
        ok_names = []
        ok_keys = []
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.recover(names, drop_standby=drop_standby)
                selected += int(result.get("selected") or 0)
                success += int(result.get("success") or 0)
                failed += int(result.get("failed") or 0)
                for name in result.get("ok_names") or []:
                    ok_names.append(name)
                    ok_keys.append(self._row_key(pid, name))
        finally:
            self._clear_active_panel()
        return {"selected": selected, "success": success, "failed": failed, "ok_names": ok_names, "ok_keys": ok_keys}

    def add_standby(self, selected_rows, panel_id=None):
        groups = self._group_selected(selected_rows)
        panels = self._select_target_panels(groups, allow_all=False, panel_id=panel_id)
        if not panels:
            return {"selected": 0, "added": 0}
        selected = added = 0
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.add_standby(names)
                selected += int(result.get("selected") or 0)
                added += int(result.get("added") or 0)
        finally:
            self._clear_active_panel()
        return {"selected": selected, "added": added}

    def promote_standby(self, selected_rows, panel_id=None):
        groups = self._group_selected(selected_rows)
        panels = self._select_target_panels(groups, allow_all=False, panel_id=panel_id)
        if not panels:
            return {"selected": 0, "scanned": 0, "recoverable": 0, "enabled": 0, "moved_401": 0, "moved_closed": 0, "skipped_by_target": 0}
        totals = {"selected": 0, "scanned": 0, "recoverable": 0, "enabled": 0, "moved_401": 0, "moved_closed": 0, "skipped_by_target": 0, "error_count": 0}
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.promote_standby(names)
                for key in totals:
                    totals[key] += int(result.get(key) or 0)
        finally:
            self._clear_active_panel()
        return totals

    def recover_closed_accounts(self, selected_rows=None, panel_id=None):
        groups = self._group_selected(selected_rows)
        panels = self._select_target_panels(groups, allow_all=not groups, panel_id=panel_id)
        if not panels:
            return {"candidates": 0, "scanned": 0, "recoverable": 0, "enabled": 0, "to_standby": 0, "skipped_by_target": 0}
        totals = {"candidates": 0, "scanned": 0, "recoverable": 0, "enabled": 0, "to_standby": 0, "skipped_by_target": 0, "error_count": 0}
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.recover_closed_accounts(names)
                for key in totals:
                    totals[key] += int(result.get(key) or 0)
        finally:
            self._clear_active_panel()
        return totals

    def delete(self, selected_rows, panel_id=None):
        groups = self._group_selected(selected_rows)
        panels = self._select_target_panels(groups, allow_all=False, panel_id=panel_id)
        if not panels:
            return {"selected": 0, "success": 0, "failed": 0}
        selected = success = failed = 0
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.delete(names)
                selected += int(result.get("selected") or 0)
                success += int(result.get("success") or 0)
                failed += int(result.get("failed") or 0)
        finally:
            self._clear_active_panel()
        return {"selected": selected, "success": success, "failed": failed}

    def manual_patrol_once(self, panel_id=None):
        panels = self._select_target_panels({}, allow_all=True, panel_id=panel_id)
        if not panels:
            raise RuntimeError("请至少配置一个可用的 CPA 面板")
        with self.lock:
            if self.auto_running:
                raise RuntimeError("自动调度正在运行，请先停止后再手动执行")
            self.auto_status = "手动大巡检中"
            self.auto_last = {}
        totals = {
            "panels": len(panels),
            "checked": 0,
            "invalid_401": 0,
            "invalid_quota": 0,
            "handled_401": 0,
            "handled_quota": 0,
            "refill_enabled": 0,
            "priority_sync_ok": 0,
            "error_count": 0,
        }
        panel_results = []
        try:
            for idx, total, pid, panel, state, _ in panels:
                self._set_active_panel(pid, idx, total)
                try:
                    result = state._auto_once()
                    panel_results.append({
                        "panel_id": pid,
                        "panel_name": panel.get("name") or pid,
                        "ok": True,
                        "trigger": "manual_patrol",
                        "summary": result,
                    })
                    scan = result.get("scan") or {}
                    totals["checked"] += int(scan.get("checked") or 0)
                    totals["invalid_401"] += int(scan.get("invalid_401") or 0)
                    totals["invalid_quota"] += int(scan.get("invalid_quota") or 0)
                    totals["handled_401"] += int(result.get("handled_401") or 0)
                    totals["handled_quota"] += int(result.get("handled_quota") or 0)
                    totals["refill_enabled"] += int(result.get("standby_enabled") or 0) + int(result.get("closed_enabled") or 0)
                    try:
                        try:
                            priority_sync = self._run_priority_sync_ssh(panel_id=pid)
                        except Exception as sync_ssh_exc:
                            priority_sync = state.priority_only_sync_via_management()
                            priority_sync["fallback"] = "management_api_priority_only"
                            priority_sync["ssh_error"] = str(sync_ssh_exc)
                        panel_results[-1]["priority_sync"] = {"ok": True, **priority_sync}
                        totals["priority_sync_ok"] += 1
                    except Exception as sync_exc:
                        panel_results[-1]["priority_sync"] = {"ok": False, "error": str(sync_exc)}
                        totals["error_count"] += 1
                except Exception as e:
                    totals["error_count"] += 1
                    panel_results.append({
                        "panel_id": pid,
                        "panel_name": panel.get("name") or pid,
                        "ok": False,
                        "trigger": "manual_patrol",
                        "error": str(e),
                    })
            return totals | {"panel_results": panel_results}
        finally:
            with self.lock:
                self.auto_last = {"trigger": "manual_patrol", "panels": panel_results, "updated_at": int(time.time())}
                self.auto_status = "手动大巡检完成" if totals.get("error_count", 0) <= 0 else "手动大巡检完成（部分异常）"
            self._clear_active_panel()

    def auto_start(self, persist=True):
        panels = self._ordered_panels(only_enabled=True)
        if not panels:
            raise RuntimeError("请至少配置一个可用的 CPA 面板")
        if persist:
            self._persist_auto_enabled(True)
        with self.lock:
            if self.auto_running:
                return {"started": False}
            self.auto_running = True
            self.auto_status = "运行中"
            self.auto_last = {}
            self._auto_last_run_at = {}
            self._auto_last_401_run_at = {}
            self._auto_last_frontier_run_at = {}
            self._auto_last_discovery_quota_probe_at = {}
            self._auto_last_priority_sync_run_at = {}
            now_ts = time.time()
            self._auto_next_run = {
                pid: self._schedule_next_big_patrol_locked(panel, now_ts)
                for _, _, pid, panel, _ in panels
                if self._auto_big_patrol_enabled_locked(panel)
            }
            self._auto_next_401_run = {
                pid: self._schedule_next_auto_401_locked(panel, state, now_ts)
                for _, _, pid, panel, state in panels
                if self._auto_401_patrol_enabled_locked(panel)
            }
            self._auto_next_frontier_run = {
                pid: self._schedule_next_frontier_locked(panel, now_ts)
                for _, _, pid, panel, _ in panels
            }
            self._auto_next_discovery_quota_probe_run = {
                pid: self._schedule_next_discovery_probe_locked(panel, now_ts)
                for _, _, pid, panel, _ in panels
                if self._auto_discovery_quota_probe_enabled_locked(panel)
            }
            self._auto_next_priority_sync_run = {}
            for _, _, pid, panel, _ in panels:
                if not self._auto_priority_sync_enabled_locked(panel):
                    continue
                self._auto_next_priority_sync_run[pid] = self._schedule_next_priority_sync_locked(panel, now_ts)
            self.auto_stop.clear()

        def worker():
            while not self.auto_stop.is_set():
                current_panels = self._ordered_panels(only_enabled=True)
                if not current_panels:
                    self._own_progress_start("auto_wait", 1, label="自动巡检等待中", message="暂无可用面板")
                    if self.auto_stop.wait(5):
                        break
                    continue

                now = time.time()
                with self.lock:
                    next_big = dict(self._auto_next_run)
                    next_401 = dict(self._auto_next_401_run)
                    next_frontier = dict(self._auto_next_frontier_run)
                    next_discovery_probe = dict(self._auto_next_discovery_quota_probe_run)
                    next_priority_sync = dict(self._auto_next_priority_sync_run)

                def claim_auto_gate(op, pid, panel):
                    return self._run_gate_claim(
                        op,
                        source="auto",
                        panel_id=pid,
                        panel_name=str((panel or {}).get("name") or pid).strip(),
                        wait=True,
                        stop_event=self.auto_stop,
                    )

                due_401 = [(idx, total, pid, panel, state) for idx, total, pid, panel, state in current_panels if float(next_401.get(pid, now + 1)) <= now]
                if due_401:
                    cycle_results = []
                    for idx, total, pid, panel, state in due_401:
                        if self.auto_stop.is_set():
                            break
                        self._set_active_panel(pid, idx, total)
                        if not claim_auto_gate("auto_check_401", pid, panel):
                            break
                        try:
                            result = state._auto_401_once()
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": True,
                                "trigger": "auto_check_401",
                                "summary": result,
                            })
                            with self.lock:
                                self.auto_status = "运行中"
                                run_at = time.time()
                                self._auto_last_401_run_at[pid] = run_at
                                self._auto_next_401_run[pid] = self._schedule_next_auto_401_locked(panel, state, run_at)
                        except Exception as e:
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": False,
                                "trigger": "auto_check_401",
                                "error": str(e),
                            })
                            with self.lock:
                                self.auto_status = f"部分异常: {panel.get('name') or pid}: {e}"
                                run_at = time.time()
                                self._auto_last_401_run_at[pid] = run_at
                                self._auto_next_401_run[pid] = self._schedule_next_auto_401_locked(panel, state, run_at)
                        finally:
                            self._run_gate_release()
                    with self.lock:
                        self.auto_last = {"trigger": "auto_check_401", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                due_big = [(idx, total, pid, panel, state) for idx, total, pid, panel, state in current_panels if float(next_big.get(pid, now + 1)) <= now]
                if due_big:
                    cycle_results = []
                    for idx, total, pid, panel, state in due_big:
                        if self.auto_stop.is_set():
                            break
                        self._set_active_panel(pid, idx, total)
                        if not claim_auto_gate("daily_big_patrol", pid, panel):
                            break
                        try:
                            result = state._auto_once()
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": True,
                                "trigger": "daily_big_patrol",
                                "summary": result,
                            })
                            with self.lock:
                                self.auto_status = "运行中"
                                run_at = time.time()
                                self._auto_last_run_at[pid] = run_at
                                self._auto_next_run[pid] = self._schedule_next_big_patrol_locked(panel, run_at)
                                if self._auto_401_patrol_enabled_locked(panel):
                                    self._auto_next_401_run[pid] = self._schedule_next_auto_401_locked(panel, state, run_at)
                                else:
                                    self._auto_next_401_run.pop(pid, None)
                                self._auto_next_frontier_run[pid] = self._schedule_next_frontier_locked(panel, run_at)
                                if self._auto_discovery_quota_probe_enabled_locked(panel):
                                    self._auto_next_discovery_quota_probe_run[pid] = self._schedule_next_discovery_probe_locked(panel, run_at)
                                else:
                                    self._auto_next_discovery_quota_probe_run.pop(pid, None)
                        except Exception as e:
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": False,
                                "trigger": "daily_big_patrol",
                                "error": str(e),
                            })
                            with self.lock:
                                self.auto_status = f"部分异常: {panel.get('name') or pid}: {e}"
                                run_at = time.time()
                                self._auto_last_run_at[pid] = run_at
                                self._auto_next_run[pid] = self._schedule_next_big_patrol_locked(panel, run_at)
                        finally:
                            self._run_gate_release()
                    for item in cycle_results:
                        if not item.get("ok"):
                            continue
                        pid = str(item.get("panel_id") or "").strip()
                        panel_name = str(item.get("panel_name") or pid).strip()
                        panel_meta = self.panel_defs.get(pid) or {"name": panel_name}
                        if not claim_auto_gate("daily_big_patrol", pid, panel_meta):
                            break
                        try:
                            try:
                                priority_sync = self._run_priority_sync_ssh(panel_id=pid)
                            except Exception as sync_ssh_exc:
                                target_state = self.states.get(pid)
                                if target_state is None:
                                    raise
                                priority_sync = target_state.priority_only_sync_via_management()
                                priority_sync["fallback"] = "management_api_priority_only"
                                priority_sync["ssh_error"] = str(sync_ssh_exc)
                            item["priority_sync"] = {"ok": True, **priority_sync}
                        except Exception as sync_exc:
                            item["priority_sync"] = {"ok": False, "error": str(sync_exc)}
                            with self.lock:
                                self.auto_status = f"部分异常: {panel_name}: {sync_exc}"
                        finally:
                            self._run_gate_release()
                    with self.lock:
                        self.auto_last = {"trigger": "daily_big_patrol", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                recovery_due = []
                next_recovery = []
                rescue_due = []
                next_rescue = []
                for idx, total, pid, panel, state in current_panels:
                    try:
                        plan = state.quota_reset_recovery_plan(now)
                    except Exception as e:
                        plan = {"enabled": False, "due_names": [], "next_ts": 0.0, "error": str(e)}
                    due_names = list(plan.get("due_names") or [])
                    next_ts = float(plan.get("next_ts") or 0)
                    if due_names:
                        recovery_due.append((idx, total, pid, panel, state, due_names))
                    elif next_ts > 0:
                        next_recovery.append((next_ts, idx, total, pid, panel, state))
                    try:
                        rescue_plan = state.rescue_401_plan(now)
                    except Exception as e:
                        rescue_plan = {"enabled": False, "due_names": [], "next_ts": 0.0, "error": str(e)}
                    rescue_due_names = list(rescue_plan.get("due_names") or [])
                    rescue_next_ts = float(rescue_plan.get("next_ts") or 0)
                    if rescue_due_names:
                        rescue_due.append((idx, total, pid, panel, state, rescue_due_names))
                    elif rescue_next_ts > 0:
                        next_rescue.append((rescue_next_ts, idx, total, pid, panel, state))

                if recovery_due:
                    cycle_results = []
                    for idx, total, pid, panel, state, due_names in recovery_due:
                        if self.auto_stop.is_set():
                            break
                        self._set_active_panel(pid, idx, total)
                        if not claim_auto_gate("quota_reset_recovery", pid, panel):
                            break
                        try:
                            result = state.auto_recover_quota_reset_accounts(due_names, now_ts=now)
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": True,
                                "trigger": "quota_reset_recovery",
                                "summary": result,
                            })
                            with self.lock:
                                self.auto_status = "运行中"
                        except Exception as e:
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": False,
                                "trigger": "quota_reset_recovery",
                                "error": str(e),
                            })
                            with self.lock:
                                self.auto_status = f"部分异常: {panel.get('name') or pid}: {e}"
                        finally:
                            self._run_gate_release()
                    with self.lock:
                        self.auto_last = {"trigger": "quota_reset_recovery", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                if rescue_due:
                    cycle_results = []
                    for idx, total, pid, panel, state, due_names in rescue_due:
                        if self.auto_stop.is_set():
                            break
                        self._set_active_panel(pid, idx, total)
                        if not claim_auto_gate("rescue_401", pid, panel):
                            break
                        try:
                            result = state.rescue_401_queue(now_ts=now, force=False, track_progress=True)
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": True,
                                "trigger": "401_rescue",
                                "due_count": len(due_names),
                                "summary": result,
                            })
                            with self.lock:
                                self.auto_status = "运行中"
                        except Exception as e:
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": False,
                                "trigger": "401_rescue",
                                "error": str(e),
                            })
                            with self.lock:
                                self.auto_status = f"部分异常: {panel.get('name') or pid}: {e}"
                        finally:
                            self._run_gate_release()
                    with self.lock:
                        self.auto_last = {"trigger": "401_rescue", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                due_frontier = [(idx, total, pid, panel, state) for idx, total, pid, panel, state in current_panels if float(next_frontier.get(pid, now + 1)) <= now]
                if due_frontier:
                    cycle_results = []
                    batch_panel = {"name": f"{len(due_frontier)}个面板并发"}
                    if not claim_auto_gate("frontier_quota", "multi", batch_panel):
                        if self.auto_stop.is_set():
                            break
                        continue
                    try:
                        result = self._run_frontier_quota_panels_concurrent(
                            due_frontier,
                            limit=None,
                            reschedule_mode="always",
                            source="auto",
                        )
                        cycle_results = list(result.get("panel_results") or [])
                        with self.lock:
                            self.auto_status = "运行中" if int(result.get("failed_panels") or 0) <= 0 else "部分异常: 有问题凭证处理部分面板失败"
                    except Exception as e:
                        cycle_results = [
                            {
                                "panel_id": pid,
                                "panel_name": (panel or {}).get("name") or pid,
                                "ok": False,
                                "trigger": "frontier_quota",
                                "error": str(e),
                            }
                            for _idx, _total, pid, panel, _state in due_frontier
                        ]
                        with self.lock:
                            self.auto_status = f"部分异常: 有问题凭证并发处理失败: {e}"
                            run_at = time.time()
                            for _idx, _total, pid, panel, _state in due_frontier:
                                self._auto_last_frontier_run_at[pid] = run_at
                                self._auto_next_frontier_run[pid] = self._schedule_next_frontier_locked(panel, run_at)
                    finally:
                        self._run_gate_release()
                    with self.lock:
                        self.auto_last = {"trigger": "frontier_quota", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                due_discovery_probe = [
                    (idx, total, pid, panel, state)
                    for idx, total, pid, panel, state in current_panels
                    if float(next_discovery_probe.get(pid, now + 1)) <= now
                    and self._auto_discovery_quota_probe_enabled_locked(panel)
                ]
                if due_discovery_probe:
                    cycle_results = []
                    for idx, total, pid, panel, state in due_discovery_probe:
                        if self.auto_stop.is_set():
                            break
                        self._set_active_panel(pid, idx, total)
                        if not claim_auto_gate("discovery_quota_probe", pid, panel):
                            break
                        try:
                            result = state.discovery_quota_probe(limit=None)
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": True,
                                "trigger": "discovery_quota_probe",
                                "summary": result,
                            })
                            with self.lock:
                                self.auto_status = "运行中"
                                run_at = time.time()
                                self._auto_last_discovery_quota_probe_at[pid] = run_at
                                self._auto_next_discovery_quota_probe_run[pid] = self._schedule_next_discovery_probe_locked(panel, run_at)
                        except Exception as e:
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": False,
                                "trigger": "discovery_quota_probe",
                                "error": str(e),
                            })
                            with self.lock:
                                self.auto_status = f"部分异常: {panel.get('name') or pid}: {e}"
                                run_at = time.time()
                                self._auto_last_discovery_quota_probe_at[pid] = run_at
                                self._auto_next_discovery_quota_probe_run[pid] = self._schedule_next_discovery_probe_locked(panel, run_at)
                        finally:
                            self._run_gate_release()
                    with self.lock:
                        self.auto_last = {"trigger": "discovery_quota_probe", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                due_priority_sync = [(idx, total, pid, panel, state) for idx, total, pid, panel, state in current_panels if float(next_priority_sync.get(pid, now + 1)) <= now]
                if due_priority_sync:
                    cycle_results = []
                    for idx, total, pid, panel, state in due_priority_sync:
                        if self.auto_stop.is_set():
                            break
                        self._set_active_panel(pid, idx, total)
                        if not claim_auto_gate("priority_sync", pid, panel):
                            break
                        try:
                            try:
                                result = self._run_priority_sync_ssh(panel_id=pid)
                            except Exception as sync_ssh_exc:
                                result = state.priority_only_sync_via_management()
                                result["fallback"] = "management_api_priority_only"
                                result["ssh_error"] = str(sync_ssh_exc)
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": True,
                                "trigger": "priority_sync",
                                "summary": result,
                            })
                            with self.lock:
                                self.auto_status = "运行中"
                                run_at = time.time()
                                self._auto_last_priority_sync_run_at[pid] = run_at
                                self._auto_next_priority_sync_run[pid] = self._schedule_next_priority_sync_locked(panel, run_at)
                        except Exception as e:
                            cycle_results.append({
                                "panel_id": pid,
                                "panel_name": panel.get("name") or pid,
                                "ok": False,
                                "trigger": "priority_sync",
                                "error": str(e),
                            })
                            with self.lock:
                                self.auto_status = f"部分异常: {panel.get('name') or pid}: {e}"
                                run_at = time.time()
                                self._auto_last_priority_sync_run_at[pid] = run_at
                                self._auto_next_priority_sync_run[pid] = self._schedule_next_priority_sync_locked(panel, run_at)
                        finally:
                            self._run_gate_release()
                    with self.lock:
                        self.auto_last = {"trigger": "priority_sync", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                with self.lock:
                    next_big = dict(self._auto_next_run)
                    next_401 = dict(self._auto_next_401_run)
                    next_frontier = dict(self._auto_next_frontier_run)
                    next_discovery_probe = dict(self._auto_next_discovery_quota_probe_run)
                    next_priority_sync = dict(self._auto_next_priority_sync_run)
                wait_candidates = []
                for idx, total, pid, panel, state in current_panels:
                    panel_name = panel.get("name") or pid
                    if float(next_401.get(pid, 0) or 0) > 0:
                        wait_candidates.append((float(next_401.get(pid)), "auto_check_401", f"下次401检测: {panel_name}，{{left}}秒后", panel_name))
                    if float(next_big.get(pid, 0) or 0) > 0:
                        wait_candidates.append((float(next_big.get(pid)), "daily_big_patrol", f"下次大巡检: {panel_name}，{{left}}秒后", panel_name))
                    if float(next_frontier.get(pid, 0) or 0) > 0:
                        wait_candidates.append((float(next_frontier.get(pid)), "frontier_quota", f"下次有问题凭证处理: {panel_name}，{{left}}秒后", panel_name))
                    if float(next_discovery_probe.get(pid, 0) or 0) > 0:
                        wait_candidates.append((float(next_discovery_probe.get(pid)), "discovery_quota_probe", f"下次发现层慢探测: {panel_name}，{{left}}秒后", panel_name))
                    if float(next_priority_sync.get(pid, 0) or 0) > 0:
                        wait_candidates.append((float(next_priority_sync.get(pid)), "priority_sync", f"下次优先级同步: {panel_name}，{{left}}秒后", panel_name))
                for recovery_ts, _, _, recovery_pid, recovery_panel, _ in next_recovery:
                    panel_name = recovery_panel.get("name") or recovery_pid
                    wait_candidates.append((float(recovery_ts), "quota_recovery", f"下次额度恢复检查: {panel_name}，{{left}}秒后", panel_name))
                for rescue_ts, _, _, rescue_pid, rescue_panel, _ in next_rescue:
                    panel_name = rescue_panel.get("name") or rescue_pid
                    wait_candidates.append((float(rescue_ts), "401_rescue", f"下次401救援: {panel_name}，{{left}}秒后", panel_name))

                wait_candidates = [item for item in wait_candidates if float(item[0]) > 0]
                if not wait_candidates:
                    self._clear_active_panel()
                    self._own_progress_start("auto_wait", AUTO_WAIT_STEP_SECONDS, label="自动调度等待中", message="暂无待执行任务")
                    if self.auto_stop.wait(AUTO_WAIT_STEP_SECONDS):
                        break
                    continue

                next_event_ts, next_kind, next_message, next_panel_name = min(wait_candidates, key=lambda item: item[0])
                next_extra = {"panel_name": next_panel_name}

                left = max(1, int(next_event_ts - now))
                next_event_label = {
                    "auto_check_401": "401检测",
                    "daily_big_patrol": "大巡检",
                    "frontier_quota": "有问题凭证处理",
                    "discovery_quota_probe": "发现层 reset_at 慢探测",
                    "priority_sync": "每日优先级同步",
                    "quota_recovery": "到点恢复检查",
                    "401_rescue": "401救援",
                }.get(next_kind, next_kind)
                self._clear_active_panel()
                self._own_progress_start(
                    "auto_wait",
                    left,
                    label="自动调度等待中",
                    message=next_message.format(left=left),
                    extra={**next_extra, "next_event": next_event_label},
                )
                waited = 0
                while waited < left and not self.auto_stop.is_set():
                    step = min(AUTO_WAIT_STEP_SECONDS, left - waited)
                    if self.auto_stop.wait(step):
                        break
                    waited += step
                    self._own_progress_update(done=waited, message=next_message.format(left=max(0, left - waited)), extra={**next_extra, "next_event": next_event_label})

            self._clear_active_panel()
            with self.lock:
                self.auto_running = False
                if self.auto_status == "运行中":
                    self.auto_status = "已停止"
                self._auto_next_run = {}
                self._auto_next_401_run = {}
                self._auto_next_frontier_run = {}
                self._auto_next_discovery_quota_probe_run = {}
                self._auto_next_priority_sync_run = {}
            self._own_progress_finish("自动巡检已停止")

        threading.Thread(target=worker, daemon=True).start()
        return {"started": True}

    def auto_stop_now(self, persist=True):
        if persist:
            self._persist_auto_enabled(False)
        with self.lock:
            self.auto_running = False
            self.auto_status = "已停止"
            self._auto_next_run = {}
            self._auto_next_401_run = {}
            self._auto_next_frontier_run = {}
            self._auto_next_discovery_quota_probe_run = {}
            self._auto_next_priority_sync_run = {}
        self.auto_stop.set()
        self._clear_active_panel()
        self._own_progress_finish("自动巡检已停止")
        return {"stopped": True}


# ─────────────────────────────────────────────────────────────────
# Auth Manager (unchanged)
# ─────────────────────────────────────────────────────────────────

class AuthManager:
    def __init__(self, conf, config_path, save_cb):
        self.cookie_name = "cliproxy_session"
        self.session_ttl = 24 * 60 * 60
        self.totp_step = 30
        self.totp_digits = 6
        self.totp_window = 1
        self._save_cb = save_cb
        self.config_path = str(config_path or "")
        self.lock = threading.RLock()
        self.sessions = {}
        self.enabled = False
        self.username = ""
        self.password = ""
        self.totp_secret = ""
        self.totp_enabled = False
        self.config_error = ""
        self.refresh(conf, config_exists=os.path.exists(self.config_path))
        self.ensure_config_keys(conf)

    def ensure_config_keys(self, conf):
        changed = False
        if "web_login_username" not in conf:
            conf["web_login_username"] = ""; changed = True
        if "web_login_password" not in conf:
            conf["web_login_password"] = ""; changed = True
        if "web_totp_secret" not in conf:
            conf["web_totp_secret"] = ""; changed = True
        if changed:
            try:
                self._save_cb()
            except Exception as e:
                self.config_error = f"config.json 无法写入登录字段: {e}"

    def _append_config_error(self, message):
        if not message:
            return
        self.config_error = f"{self.config_error} {message}".strip() if self.config_error else str(message)

    def refresh(self, conf, config_exists=True):
        with self.lock:
            self._cleanup_sessions()
            self.config_error = ""
            user = conf.get("web_login_username")
            pwd = conf.get("web_login_password")
            totp_secret = conf.get("web_totp_secret")
            self.totp_secret = ""
            self.totp_enabled = False
            if user is None and pwd is None:
                self.enabled = False; self.username = ""; self.password = ""
                if not config_exists:
                    self.config_error = "config.json 不存在，当前按免登录模式运行。"
                return
            if not isinstance(user, str) or not isinstance(pwd, str):
                self.enabled = False; self.username = ""; self.password = ""
                self.config_error = "登录配置字段类型错误，已降级为免登录。"; return
            user = user.strip(); pwd = pwd.strip()
            if not user and not pwd:
                self.enabled = False; self.username = ""; self.password = ""; return
            if not user or not pwd:
                self.enabled = False; self.username = ""; self.password = ""
                self.config_error = "登录配置不完整（需同时填写账号和密码），已降级为免登录。"; return
            if len(user) > 128 or len(pwd) > 256:
                self.enabled = False; self.username = ""; self.password = ""
                self.config_error = "登录配置长度不合法，已降级为免登录。"; return
            if totp_secret is None:
                totp_secret = ""
            if not isinstance(totp_secret, str):
                self._append_config_error("二步验证密钥字段类型错误，已降级为仅密码登录。")
            else:
                normalized_secret, secret_ok = _normalize_totp_secret(totp_secret)
                if totp_secret.strip():
                    if not secret_ok or not _decode_totp_secret(normalized_secret):
                        self._append_config_error("二步验证密钥格式错误，已降级为仅密码登录。")
                    else:
                        self.totp_secret = normalized_secret
                        self.totp_enabled = True
            self.enabled = True; self.username = user; self.password = pwd

    def _cleanup_sessions(self):
        now = int(time.time())
        for k in [k for k, v in self.sessions.items() if int(v or 0) <= now]:
            self.sessions.pop(k, None)

    def _extract_cookie_token(self, headers):
        cookie = str(headers.get("Cookie") or "")
        for part in cookie.split(";"):
            kv = part.strip().split("=", 1)
            if len(kv) == 2 and kv[0].strip() == self.cookie_name:
                return kv[1].strip()
        return ""

    def _is_authenticated_locked(self, headers):
        if not self.enabled:
            return True
        self._cleanup_sessions()
        token = self._extract_cookie_token(headers)
        return bool(token and token in self.sessions)

    def is_authenticated(self, headers):
        with self.lock:
            return self._is_authenticated_locked(headers)

    def login(self, username, password, otp_code=None):
        u = str(username or "").strip(); p = str(password or "").strip()
        if len(u) < 1 or len(p) < 1 or len(u) > 128 or len(p) > 256:
            return {"ok": False, "error": "账号或密码错误。"}
        if any(ord(ch) < 32 for ch in (u + p)):
            return {"ok": False, "error": "输入格式不合法。"}
        with self.lock:
            if not self.enabled:
                return {"ok": True, "token": ""}
            if not (hmac.compare_digest(u, self.username) and hmac.compare_digest(p, self.password)):
                return {"ok": False, "error": "账号或密码错误。"}
            if self.totp_enabled and not _verify_totp(self.totp_secret, otp_code, step=self.totp_step, digits=self.totp_digits, window=self.totp_window):
                return {"ok": False, "error": "二步验证码错误。"}
            token = secrets.token_urlsafe(32)
            self.sessions[token] = int(time.time()) + self.session_ttl
            return {"ok": True, "token": token}

    def logout(self, headers):
        with self.lock:
            token = self._extract_cookie_token(headers)
            if token:
                self.sessions.pop(token, None)
        return {"ok": True}

    def auth_state(self, headers):
        with self.lock:
            return {"ok": True, "enabled": self.enabled,
                    "authenticated": self._is_authenticated_locked(headers),
                    "totp_enabled": self.totp_enabled,
                    "totp_required": self.enabled and self.totp_enabled,
                    "totp_digits": self.totp_digits,
                    "config_error": self.config_error}

    def request_is_secure(self, headers):
        for key in ("X-Forwarded-Proto", "X-Forwarded-Scheme"):
            value = str(headers.get(key) or "")
            proto = value.split(",", 1)[0].strip().lower()
            if proto:
                return proto == "https"
        forwarded_ssl = str(headers.get("X-Forwarded-Ssl") or "").strip().lower()
        if forwarded_ssl in {"on", "1", "true", "yes"}:
            return True
        for key in ("Origin", "Referer"):
            value = str(headers.get(key) or "").strip().lower()
            if value.startswith("https://"):
                return True
            if value.startswith("http://"):
                return False
        return False

    def cookie_header(self, token, secure=False):
        parts = [f"{self.cookie_name}={token or ''}", "Path=/", "HttpOnly", "SameSite=Lax"]
        if secure:
            parts.append("Secure")
        if not token:
            parts.append("Max-Age=0")
        else:
            parts.append(f"Max-Age={self.session_ttl}")
        return "; ".join(parts)


# ─────────────────────────────────────────────────────────────────
# Web Page HTML
# ─────────────────────────────────────────────────────────────────

WEB_ASSET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web_assets")
WEB_WALLPAPER_DIR = os.path.join(WEB_ASSET_DIR, "wallpapers")
TOKEN_RESCUE_SSH_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "token_rescue_guard_ssh.py")

WEB_PAGE = r"""<!doctype html>
<html lang="zh-CN"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>CliproxyAccountCleaner v1.4.0</title>
<style>
.root{}
:root{--bg:#fff8fb;--panel:rgba(255,252,253,.92);--panel-strong:#fffdfd;--line:#f0c8da;--line2:#f7dfea;--btn:#ff7aa9;--btn2:#ee5b92;--text:#4f2940;--muted:#8e6278;--thead:#fff0f6;--shadow:0 24px 60px rgba(167,74,118,.15);--shadow-soft:0 12px 28px rgba(167,74,118,.08)}
*{box-sizing:border-box}html,body{height:100%}body{margin:0;background:
radial-gradient(circle at 0% 0%,rgba(255,207,226,.9),transparent 28%),
radial-gradient(circle at 100% 0%,rgba(255,235,210,.85),transparent 24%),
linear-gradient(180deg,#fff8fb 0%,#fff3f8 42%,#fffafc 100%);color:var(--text);font-family:"Avenir Next","PingFang SC","Hiragino Sans GB","Segoe UI",sans-serif;font-size:14px;letter-spacing:.01em}
.window{margin:16px;border:1px solid rgba(240,200,218,.85);background:var(--panel);backdrop-filter:blur(10px);min-height:calc(100% - 32px);display:flex;flex-direction:column;border-radius:24px;overflow:hidden;box-shadow:var(--shadow)}
.topline{padding:18px 20px 14px;border-bottom:1px solid var(--line2);background:
linear-gradient(135deg,rgba(255,255,255,.96),rgba(255,242,248,.92)),
radial-gradient(circle at 10% 0%,rgba(255,194,221,.45),transparent 30%);
display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:flex-start}
#summaryLine{font-size:20px;font-weight:700;line-height:1.35;letter-spacing:.01em;max-width:min(900px,100%)}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.btn{border:1px solid rgba(242,164,196,.9);background:linear-gradient(180deg,var(--btn),var(--btn2));color:#fff;padding:7px 14px;cursor:pointer;border-radius:12px;min-height:36px;transition:transform .18s ease,box-shadow .18s ease,background .18s ease;border-bottom-width:2px;box-shadow:0 8px 16px rgba(238,91,146,.16)}.btn:hover{background:linear-gradient(180deg,#ff87b1,#e64d88);transform:translateY(-1px);box-shadow:0 10px 20px rgba(238,91,146,.22)}.btn:focus-visible{outline:none;box-shadow:0 0 0 4px rgba(255,127,176,.18),0 8px 16px rgba(238,91,146,.16)}.btn:active{transform:translateY(1px)}.btn:disabled{opacity:.55;cursor:not-allowed;transform:none;box-shadow:none}.btn.danger{background:linear-gradient(180deg,#ff7b8f,#ef516f);border-color:#f3a2b3}
.section{margin:0 12px 12px;padding:14px 16px 10px;border:1px solid rgba(240,200,218,.8);background:linear-gradient(180deg,rgba(255,255,255,.92),rgba(255,247,251,.92));border-radius:18px;box-shadow:var(--shadow-soft);animation:cardIn .28s ease}
.title{font-size:16px;color:#2f4056;margin:0;font-weight:700;letter-spacing:.01em}
.row{display:grid;grid-template-columns:repeat(12,minmax(80px,1fr));gap:10px 12px;margin-bottom:8px}.field{display:flex;align-items:center;gap:8px;min-width:0}.field label{white-space:nowrap;color:#7d5670;font-size:13px;font-weight:600}.field input,.field select,.field textarea{border:1px solid rgba(240,200,218,.95);background:rgba(255,255,255,.98);padding:4px 10px;width:100%;border-radius:12px;outline:none;box-shadow:inset 0 1px 0 rgba(255,255,255,.9)}.field input,.field select{height:38px}.field textarea{min-height:116px;padding:10px;resize:vertical;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;line-height:1.5}.field input:focus,.field select:focus,.field textarea:focus{border-color:#ff92bf;box-shadow:0 0 0 4px rgba(255,142,190,.12)}
.s2{grid-column:span 2}.s3{grid-column:span 3}.s4{grid-column:span 4}.s5{grid-column:span 5}.s6{grid-column:span 6}.note{border:1px solid rgba(247,223,234,.95);background:linear-gradient(180deg,#fff7fb,#fff1f8);padding:9px 11px;margin-bottom:8px;color:var(--muted);border-radius:12px;line-height:1.55}
.ops{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:8px}.ops .btn{min-width:102px;padding:6px 10px}
.hero-strip{padding:0 12px 12px}
.hero-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.hero-card{border:1px solid rgba(240,200,218,.85);background:linear-gradient(180deg,rgba(255,255,255,.95),rgba(255,243,248,.9));border-radius:18px;padding:14px 16px;min-height:108px;box-shadow:var(--shadow-soft);display:flex;flex-direction:column;justify-content:space-between;animation:cardIn .3s ease}
.hero-label{font-size:12px;color:#8e6278;letter-spacing:.08em;text-transform:uppercase}
.hero-value{font-size:28px;font-weight:800;color:#3f2332;line-height:1.1}
.hero-sub{font-size:13px;color:#8e6278;line-height:1.45}
.status-strip{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin-top:10px}
.status-card{border:1px solid rgba(240,200,218,.85);background:linear-gradient(180deg,#fffdfd,#fff3f8);border-radius:18px;padding:12px 14px;box-shadow:var(--shadow-soft);display:flex;flex-direction:column;gap:6px}
.status-card .k{font-size:12px;color:#8e6278;letter-spacing:.08em;text-transform:uppercase}
.status-card .v{font-size:18px;font-weight:800;color:#4c273b;line-height:1.25}
.status-card .s{font-size:12px;color:#8e6278;line-height:1.5}
.status-card.ok{border-color:#b7e8c8;background:linear-gradient(180deg,#f8fffb,#eefbf4)}
.status-card.warn{border-color:#f4d0aa;background:linear-gradient(180deg,#fffaf6,#fff3e9)}
.status-card.error{border-color:#f1a7b9;background:linear-gradient(180deg,#fff5f7,#ffe7ee)}
.status-card.off{border-color:#ead8e1;background:linear-gradient(180deg,#fffafb,#f8f1f5)}
.table-wrap{margin:0 12px 12px;border:1px solid rgba(240,200,218,.9);background:rgba(255,255,255,.96);display:flex;flex-direction:column;min-height:320px;max-height:54vh;border-radius:18px;overflow:hidden;box-shadow:var(--shadow-soft)}.scroll{overflow:auto;flex:1}table{width:100%;border-collapse:collapse;table-layout:fixed}
thead th{position:sticky;top:0;background:linear-gradient(180deg,var(--thead),#ffeaf3);border-bottom:1px solid rgba(240,200,218,.9);padding:11px 8px;text-align:left;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:#875a72}
tbody td{border-bottom:1px solid #f8ddeb;padding:10px 8px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:rgba(255,255,255,.98)}tbody tr:hover td{background:#fff4fa}tbody tr.sel td{background:#ffe8f3}
.table-wrap tbody td.wrap{white-space:normal;vertical-align:top}
.cell-main{font-size:13px;font-weight:700;color:#523042;line-height:1.4}
.cell-sub{margin-top:4px;font-size:12px;color:#8e6278;line-height:1.45;white-space:normal;word-break:break-word}
.status-cell{display:flex;flex-direction:column;gap:6px}
.status-note{font-size:12px;color:#8e6278;line-height:1.35}
.status-chip{display:inline-flex;align-items:center;justify-content:center;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:700;border:1px solid transparent;min-width:78px}
.status-active{background:#ecfbf2;color:#26734c;border-color:#bde5cb}
.status-closed{background:#f7f0f4;color:#8a6678;border-color:#e7d7df}
.status-standby{background:#f6f0ff;color:#7256a6;border-color:#ddcff8}
.status-invalid_401{background:#ffe7ee;color:#c63e66;border-color:#f6b6c8}
.status-invalid_quota{background:#fff3e9;color:#c27426;border-color:#f4d0aa}
.status-unknown{background:#eef3ff;color:#4668a8;border-color:#cad9ff}
.statusbar{border-top:1px solid var(--line2);padding:10px 12px;background:linear-gradient(180deg,#fff6fb,#fff1f7);display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;color:#7d5670}
.modal-mask{position:fixed;inset:0;background:rgba(78,21,45,.28);display:none;align-items:center;justify-content:center;padding:20px}.modal{width:min(760px,100%);background:#fffafc;border:1px solid var(--line);box-shadow:0 8px 22px rgba(94,36,66,.22);padding:14px;border-radius:14px}.modal pre{white-space:pre-wrap;max-height:58vh;overflow:auto;background:#fff6fb;border:1px solid var(--line2);padding:10px;border-radius:10px}
.login-mask{position:fixed;inset:0;background:rgba(252,236,245,.88);backdrop-filter:blur(2px);display:none;align-items:center;justify-content:center;padding:16px;z-index:9999}
.login-card{width:min(420px,100%);background:#fff;border:1px solid var(--line);border-radius:16px;box-shadow:0 12px 28px rgba(214,95,144,.25);padding:18px}
.login-card h2{margin:0 0 6px;color:#c24f83}.login-card p{margin:0 0 12px;color:#8a5d73}
.login-card .err{min-height:20px;color:#d73662;font-size:13px}
.progress-wrap{border:1px solid var(--line2);background:#fff8fc;padding:10px 12px;margin-bottom:8px;border-radius:10px;display:none}
.progress-wrap.active{display:block}
.progress-bar-outer{width:100%;height:22px;background:#f6dbe8;border-radius:11px;overflow:hidden;margin:6px 0}
.progress-bar-inner{height:100%;background:linear-gradient(90deg,#ff78ac,#ff5a98);border-radius:11px;transition:width .3s ease;min-width:0;display:flex;align-items:center;justify-content:center;font-size:12px;color:#fff;font-weight:bold}
.progress-text{font-size:13px;color:#8a5d73;line-height:1.6}
.progress-text b{color:#5a3146}
.progress-stats{display:flex;flex-wrap:wrap;gap:6px 14px;margin-top:4px;font-size:12px}
.progress-stats .ps-item{padding:2px 8px;background:#fff1f7;border:1px solid #f2c8da;border-radius:8px}
.ps-item.bad{background:#ffe0e8;border-color:#f5a0b5;color:#c43860}
.panelbar{padding:10px 12px;border-bottom:1px solid var(--line2);background:#fff7fb}
.panelbar-title{font-size:13px;color:#8a5d73;margin-bottom:8px}
.paneltabs{display:flex;gap:8px;flex-wrap:wrap}
.paneltab{border:1px solid #f2bfd2;background:#fff;color:var(--text);padding:7px 14px;border-radius:999px;cursor:pointer;transition:all .18s}
.paneltab:hover{border-color:#f49abc;background:#fff2f8}
.paneltab.active{background:linear-gradient(90deg,#ff78ac,#ff5a98);border-color:#ff5a98;color:#fff;box-shadow:0 8px 18px rgba(255,90,152,.22)}
.paneltab:disabled{opacity:.7;cursor:wait}
.panelbar-note{margin-top:8px}
.section-nav-wrap{position:sticky;top:0;z-index:35;padding:10px 12px 0;background:linear-gradient(180deg,rgba(255,247,251,.88),rgba(255,247,251,0))}
.section-nav{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px}
.section-nav-btn{appearance:none;border:1px solid rgba(240,200,218,.82);background:rgba(255,255,255,.82);color:var(--text);padding:7px 13px;border-radius:999px;cursor:pointer;font-size:12px;font-weight:700;letter-spacing:.02em;transition:transform .18s ease,background .18s ease,border-color .18s ease,box-shadow .18s ease}
.section-nav-btn:hover{transform:translateY(-1px);background:#fff6fa;border-color:#f4a5c5}
.section-nav-btn.active{background:linear-gradient(90deg,#ff78ac,#ff5a98);border-color:#ff5a98;color:#fff;box-shadow:0 10px 20px rgba(255,90,152,.2)}
.context-ribbon{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.context-card{border:1px solid rgba(240,200,218,.82);background:linear-gradient(180deg,rgba(255,255,255,.92),rgba(255,243,248,.84));border-radius:16px;padding:13px 14px;box-shadow:var(--shadow-soft);min-height:88px;display:flex;flex-direction:column;justify-content:space-between}
.context-card .k{font-size:11px;color:#8a5d73;letter-spacing:.1em;text-transform:uppercase}
.context-card .v{margin-top:8px;font-size:22px;font-weight:800;color:#4c273b;line-height:1.2}
.context-card .s{margin-top:7px;font-size:12px;color:#8e6278;line-height:1.5}
.section-anchor{scroll-margin-top:168px}
.title-row{display:flex;justify-content:space-between;gap:10px;align-items:flex-start;flex-wrap:wrap;margin-bottom:8px}
.title-actions{display:flex;gap:8px;flex-wrap:wrap}
.btn.soft{background:#fff;border-color:#f2bfd2;color:#b24b79}
.btn.soft:hover{background:#fff1f7;color:#a63e6f}
.settings-shell{padding-bottom:2px}
.settings-shell.collapsed{display:none}
.panel-manager-sub{font-size:12px;color:#8a5d73;margin-top:-2px}
.panel-manager{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-bottom:8px}
.panel-card{border:1px solid var(--line2);background:linear-gradient(180deg,#fff8fc,#fff);border-radius:14px;padding:12px;display:flex;flex-direction:column;gap:10px;min-height:156px;box-shadow:0 8px 18px rgba(214,95,144,.06)}
.panel-card.active{border-color:#ff8fbe;box-shadow:0 10px 22px rgba(255,90,152,.18);background:linear-gradient(180deg,#fff0f7,#fff)}
.panel-card.disabled{opacity:.72}
.panel-card-top{display:flex;justify-content:space-between;gap:10px;align-items:flex-start}
.panel-card-title{font-size:16px;font-weight:700;color:#5a3146;line-height:1.3}
.panel-card-url{font-size:12px;color:#8a5d73;word-break:break-all;line-height:1.45}
.panel-badges{display:flex;gap:6px;flex-wrap:wrap}
.panel-badge{display:inline-flex;align-items:center;padding:3px 8px;border-radius:999px;font-size:12px;border:1px solid #f2bfd2;background:#fff4fa;color:#b24b79}
.panel-badge.active{background:#ffe0ef;border-color:#ff9cc4;color:#b34072}
.panel-badge.ok{background:#eefbf4;border-color:#b7e8c8;color:#2b7b4f}
.panel-badge.off{background:#f8f1f5;border-color:#ead8e1;color:#8f6b7c}
.panel-card-meta{font-size:12px;color:#8a5d73;line-height:1.5}
.panel-card-schedule{display:flex;flex-direction:column;gap:6px}
.panel-schedule-item{display:grid;grid-template-columns:38px minmax(0,1fr);gap:8px;padding:7px 9px;border:1px solid rgba(240,200,218,.75);background:rgba(255,255,255,.92);border-radius:12px}
.panel-schedule-order{font-size:12px;color:#b24b79;font-weight:700}
.panel-schedule-kind{font-size:13px;font-weight:700;color:#5a3146}
.panel-schedule-time{font-size:12px;color:#8a5d73;line-height:1.4}
.panel-card-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:auto}
.panel-card-actions .btn{padding:5px 10px;min-height:30px}
.panel-toggle{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:#8a5d73;white-space:nowrap}
.panel-toggle input{width:16px;height:16px}
.panel-manager-empty{border:1px dashed #ebb8cd;background:#fff8fc;border-radius:14px;padding:18px;color:#8a5d73;line-height:1.7}
.panel-editor .row{margin-top:8px}
.panel-editor .err{min-height:18px;color:#d73662;font-size:13px}
.delete-stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.delete-card{border:1px solid var(--line2);background:linear-gradient(180deg,#fffdfd,#fff2f8);border-radius:16px;padding:14px 16px;min-height:96px;box-shadow:var(--shadow-soft);animation:cardIn .3s ease}
.delete-card .k{font-size:12px;color:#8a5d73}
.delete-card .v{margin-top:6px;font-size:26px;font-weight:800;color:#c24f83}
.delete-card .s{margin-top:6px;font-size:12px;line-height:1.45;color:#9a6b81}
.insights-grid{display:grid;grid-template-columns:1.08fr 1fr 1fr;gap:12px;align-items:stretch}
.chart-card{border:1px solid var(--line2);background:linear-gradient(180deg,rgba(255,255,255,.9),rgba(255,244,249,.78));border-radius:18px;padding:14px 16px;min-height:214px;box-shadow:var(--shadow-soft);position:relative;overflow:hidden}
.chart-card::before{content:"";position:absolute;inset:-40% -30% auto auto;width:180px;height:180px;border-radius:999px;background:radial-gradient(circle,rgba(255,122,169,.18),transparent 66%);pointer-events:none}.chart-card>*{position:relative}
.chart-card.wide{grid-column:span 2}.chart-head{display:flex;justify-content:space-between;gap:10px;align-items:flex-start;margin-bottom:12px}.chart-title{font-size:15px;font-weight:800;color:#2f4056}.chart-sub{font-size:12px;color:#8a5d73;line-height:1.45;margin-top:3px}.chart-meta{font-size:12px;color:#6d879a;background:rgba(255,255,255,.56);border:1px solid rgba(255,255,255,.32);padding:4px 8px;border-radius:999px;white-space:nowrap}
.donut-wrap{display:flex;align-items:center;gap:14px}.donut-viz{width:132px;height:132px;border-radius:50%;background:conic-gradient(var(--donut,rgba(120,150,170,.28)));box-shadow:inset 0 0 0 1px rgba(255,255,255,.55),0 14px 28px rgba(24,56,82,.12);position:relative;flex:0 0 auto}.donut-viz::after{content:"";position:absolute;inset:18px;border-radius:50%;background:linear-gradient(180deg,rgba(255,255,255,.86),rgba(238,247,252,.66));box-shadow:inset 0 1px 0 rgba(255,255,255,.7)}.donut-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;z-index:2}.donut-center .big{font-size:26px;font-weight:900;color:#15324a}.donut-center .small{font-size:12px;color:#607a8e}.chart-legend{display:flex;flex-direction:column;gap:7px;min-width:0}.legend-item{display:flex;align-items:center;gap:8px;font-size:12px;color:#557284}.legend-dot{width:10px;height:10px;border-radius:999px;flex:0 0 auto}.legend-label{min-width:58px}.legend-value{font-weight:800;color:#17324b}
.bar-list{display:flex;flex-direction:column;gap:9px}.bar-row{display:grid;grid-template-columns:52px minmax(0,1fr) 44px;gap:8px;align-items:center}.bar-label{font-size:12px;font-weight:800;color:#35546a}.bar-track{height:11px;border-radius:999px;background:rgba(120,150,170,.15);overflow:hidden;box-shadow:inset 0 1px 2px rgba(24,56,82,.08)}.bar-fill{height:100%;border-radius:999px;background:linear-gradient(90deg,#55a9e8,#2e6f9f);min-width:2px}.bar-value{text-align:right;font-size:12px;font-weight:800;color:#17324b}.mini-bars{display:grid;grid-template-columns:repeat(5,1fr);gap:9px;align-items:end;min-height:114px;margin-top:8px}.mini-bar{display:flex;flex-direction:column;align-items:center;gap:7px}.mini-bar-stick{width:100%;min-height:8px;border-radius:12px 12px 5px 5px;background:linear-gradient(180deg,#ff8ab5,#4f8fbe);box-shadow:0 8px 18px rgba(24,56,82,.12)}.mini-bar-label{font-size:11px;color:#607a8e;text-align:center}.mini-bar-value{font-size:13px;font-weight:900;color:#17324b}.ops-kpi-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:10px 0 12px}.ops-kpi{border:1px solid rgba(255,255,255,.3);background:linear-gradient(180deg,rgba(255,255,255,.58),rgba(221,237,247,.24));border-radius:14px;padding:10px 11px;box-shadow:inset 0 1px 0 rgba(255,255,255,.35)}.ops-kpi .k{font-size:11px;color:#607a8e;letter-spacing:.06em}.ops-kpi .v{margin-top:4px;font-size:22px;line-height:1;font-weight:900;color:#163149}.ops-kpi .s{margin-top:5px;font-size:11px;color:#6d879a;line-height:1.35}.ops-meter{height:12px;border-radius:999px;background:linear-gradient(90deg,#3fc58b var(--ok,0%),rgba(255,255,255,.46) var(--ok,0%));box-shadow:inset 0 1px 2px rgba(24,56,82,.10),0 10px 18px rgba(24,56,82,.08);overflow:hidden}.ops-next{margin-top:10px;border:1px solid rgba(255,255,255,.3);background:rgba(255,255,255,.42);border-radius:14px;padding:10px 12px;color:#557284;font-size:12px;line-height:1.55}.email-domain-list{max-height:250px;overflow:auto;display:flex;flex-direction:column;gap:8px;padding-right:3px}.email-domain-row{display:grid;grid-template-columns:minmax(112px,1.35fr) minmax(84px,2fr) 74px;gap:8px;align-items:center}.email-domain-name{font-size:12px;font-weight:900;color:#17324b;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.email-domain-meta{text-align:right;font-size:12px;color:#607a8e}.email-domain-meta b{color:#d94d75}.email-401-list{max-height:250px;overflow:auto;display:flex;flex-direction:column;gap:8px;padding-right:3px}.email-401-item{border:1px solid rgba(255,255,255,.34);background:rgba(255,255,255,.48);border-radius:13px;padding:9px 10px}.email-401-main{display:flex;justify-content:space-between;gap:10px;align-items:center}.email-401-email{font-size:13px;font-weight:900;color:#17324b;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.email-401-tag{flex:0 0 auto;font-size:11px;border:1px solid rgba(255,107,143,.24);background:rgba(255,231,238,.7);color:#c63e66;border-radius:999px;padding:3px 8px}.email-401-sub{margin-top:5px;font-size:12px;color:#607a8e;line-height:1.45;word-break:break-all}.chart-empty{padding:22px 0;color:#6d879a;line-height:1.7;text-align:center}
.token-rescue-controls{margin-top:8px}.token-rescue-actions{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}.token-rescue-output{display:none;max-height:260px;overflow:auto;white-space:pre-wrap;word-break:break-word;border:1px solid rgba(255,255,255,.32);background:rgba(248,252,255,.54);border-radius:14px;padding:10px 12px;color:#17324b;font-size:12px;line-height:1.55}.token-rescue-output.active{display:block}.token-rescue-check{display:flex;align-items:center;gap:7px;color:#537083;font-size:12px;min-height:38px}.token-rescue-check input{width:16px;height:16px}

.details-collapsed #deleteStatsSection,.details-collapsed #priorityStatsSection,.details-collapsed #filtersSection,.details-collapsed #accountsTableSection{display:none}.actions-section.collapsed .actions-fold{display:none}.actions-section.collapsed{padding-bottom:8px}.actions-fold{margin-top:8px}.action-summary{display:flex;justify-content:space-between;gap:10px;align-items:center;flex-wrap:wrap}.action-summary .note{margin:0;flex:1 1 260px}.display-mode .select-col,.display-mode td.select-cell{display:none}.display-mode tbody tr{cursor:default}.actions-open tbody tr{cursor:pointer}.display-mode tbody tr.sel td{background:rgba(255,255,255,.98)}
@keyframes cardIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
@media (max-width:980px){.row{grid-template-columns:repeat(6,minmax(80px,1fr))}.s6,.s5,.s4,.s3,.s2{grid-column:span 6}.table-wrap{max-height:45vh}.status-strip,.delete-stats,.panel-manager,.hero-grid,.context-ribbon,.insights-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:720px){.window{margin:10px;border-radius:18px;min-height:calc(100% - 20px)}.topline{padding:14px 14px 10px}.section{margin:0 8px 10px;padding:12px 12px 8px}.table-wrap{margin:0 8px 10px;border-radius:16px}.section-nav-wrap{padding:8px 8px 0}.status-strip,.panel-manager,.delete-stats,.hero-grid,.context-ribbon,.insights-grid{grid-template-columns:repeat(1,minmax(0,1fr))}.chart-card.wide{grid-column:span 1}.donut-wrap{flex-direction:column;align-items:flex-start}#summaryLine{font-size:17px}}
</style>
<style>
:root{--wallpaper-image:url('/wallpapers/alpine-eva.jpg');--bg:#e9f1f6;--panel:rgba(228,240,248,.28);--panel-strong:rgba(247,251,255,.62);--line:rgba(255,255,255,.32);--line2:rgba(182,208,226,.52);--glass:rgba(255,255,255,.2);--glass-strong:rgba(255,255,255,.34);--btn:#4f8fbe;--btn2:#1f4f7c;--text:#102536;--muted:#4f687a;--thead:rgba(230,243,251,.9);--shadow:0 30px 72px rgba(15,39,60,.18);--shadow-soft:0 14px 34px rgba(18,47,72,.12)}
body{position:relative;isolation:isolate;background:linear-gradient(180deg,#edf4f9 0%,#f5f9fb 100%);color:var(--text);overflow-x:hidden}
body::before{content:"";position:fixed;inset:-4%;background-image:radial-gradient(circle at 18% 16%,rgba(122,192,255,.22),transparent 22%),linear-gradient(180deg,rgba(12,25,38,.2),rgba(18,37,55,.08)),var(--wallpaper-image);background-size:cover,auto,cover;background-position:center,center,center;filter:saturate(1.08) brightness(.95) contrast(1.02);transform:scale(1.05);z-index:-2;animation:ambientShift 28s ease-in-out infinite alternate}
body::after{content:"";position:fixed;inset:0;background:linear-gradient(180deg,rgba(235,245,251,.32),rgba(244,249,252,.68) 44%,rgba(248,251,253,.88)),radial-gradient(circle at 12% 0%,rgba(255,255,255,.34),transparent 34%),radial-gradient(circle at 88% 10%,rgba(170,220,255,.18),transparent 24%),radial-gradient(circle at 50% 100%,rgba(255,228,188,.14),transparent 28%);backdrop-filter:blur(20px) saturate(124%);z-index:-1}
body[data-scene="alpine"]{--wallpaper-image:url('/wallpapers/alpine-eva.jpg')}
body[data-scene="louise"]{--wallpaper-image:url('/wallpapers/lake-louise.jpg')}
body[data-scene="glacier"]{--wallpaper-image:url('/wallpapers/glacier-morning.jpg')}
::-webkit-scrollbar{width:11px;height:11px}
::-webkit-scrollbar-track{background:rgba(241,247,251,.42)}
::-webkit-scrollbar-thumb{background:linear-gradient(180deg,rgba(106,152,186,.66),rgba(60,101,135,.76));border-radius:999px;border:2px solid rgba(240,246,250,.74)}
.window{position:relative;margin:18px;border:1px solid rgba(255,255,255,.34);background:linear-gradient(180deg,rgba(227,239,248,.36),rgba(255,255,255,.16));backdrop-filter:blur(28px) saturate(165%);min-height:calc(100% - 36px);box-shadow:var(--shadow),inset 0 1px 0 rgba(255,255,255,.42)}
.window::before{content:"";position:absolute;inset:0;background:linear-gradient(180deg,rgba(255,255,255,.18),rgba(255,255,255,0) 22%,rgba(167,209,236,.08) 100%);pointer-events:none}
.topline{padding:22px 24px 16px;border-bottom:1px solid rgba(255,255,255,.22);background:linear-gradient(180deg,rgba(244,250,254,.5),rgba(223,237,247,.18));backdrop-filter:blur(22px) saturate(150%);align-items:center}
.headline{display:flex;flex-direction:column;gap:12px;max-width:min(920px,100%)}
#summaryLine{font-size:22px;font-weight:800;line-height:1.35;color:#0d2436;text-shadow:0 1px 0 rgba(255,255,255,.42)}
.scene-bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.scene-label{font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#5d7687;font-weight:700}
.scene-picker{display:flex;gap:8px;flex-wrap:wrap}
.scene-chip{appearance:none;display:inline-flex;align-items:center;justify-content:center;border:1px solid rgba(255,255,255,.34);background:linear-gradient(180deg,rgba(255,255,255,.42),rgba(214,231,243,.22));color:#17324a;padding:7px 12px;border-radius:999px;min-height:34px;font-size:12px;font-weight:700;cursor:pointer;backdrop-filter:blur(18px);box-shadow:0 10px 22px rgba(24,56,82,.12),inset 0 1px 0 rgba(255,255,255,.36);transition:transform .2s ease,box-shadow .2s ease,background .2s ease,border-color .2s ease}
.scene-chip:hover{transform:translateY(-1px);box-shadow:0 14px 28px rgba(24,56,82,.16),inset 0 1px 0 rgba(255,255,255,.42)}
.scene-chip.active{background:linear-gradient(180deg,rgba(75,136,184,.95),rgba(34,83,122,.94));border-color:rgba(196,230,255,.34);color:#f5fbff;box-shadow:0 16px 30px rgba(25,59,88,.24),inset 0 1px 0 rgba(255,255,255,.24)}
.toolbar{gap:10px;align-items:center}
.btn{position:relative;overflow:hidden;border:1px solid rgba(255,255,255,.24);background:linear-gradient(180deg,rgba(81,143,189,.96),rgba(34,82,122,.96));color:#f7fbff;padding:8px 15px;min-height:38px;border-radius:14px;box-shadow:0 14px 26px rgba(25,59,88,.22),inset 0 1px 0 rgba(255,255,255,.32),inset 0 -1px 0 rgba(12,27,42,.16);transition:transform .18s ease,box-shadow .18s ease,filter .18s ease,background .18s ease}
.btn::before{content:"";position:absolute;left:1px;right:1px;top:1px;height:48%;border-radius:inherit;background:linear-gradient(180deg,rgba(255,255,255,.38),rgba(255,255,255,0));pointer-events:none}
.btn:hover{background:linear-gradient(180deg,rgba(96,160,208,.98),rgba(39,91,132,.98));transform:translateY(-1px);box-shadow:0 18px 30px rgba(25,59,88,.26),inset 0 1px 0 rgba(255,255,255,.36),inset 0 -1px 0 rgba(12,27,42,.18)}
.btn:focus-visible{outline:none;box-shadow:0 0 0 4px rgba(115,185,255,.2),0 18px 30px rgba(25,59,88,.26)}
.btn:active{transform:translateY(1px);filter:saturate(.95)}
.btn:disabled{opacity:.55;cursor:not-allowed;transform:none;box-shadow:none}
.btn.soft{background:linear-gradient(180deg,rgba(255,255,255,.62),rgba(218,233,243,.3));border-color:rgba(255,255,255,.32);color:#17324b;box-shadow:0 10px 22px rgba(24,56,82,.12),inset 0 1px 0 rgba(255,255,255,.44)}
.btn.soft:hover{background:linear-gradient(180deg,rgba(255,255,255,.78),rgba(225,239,247,.4));color:#102739}
.btn.danger{background:linear-gradient(180deg,rgba(225,116,143,.95),rgba(182,58,89,.96));border-color:rgba(255,214,224,.3);box-shadow:0 14px 26px rgba(121,31,60,.18),inset 0 1px 0 rgba(255,255,255,.28),inset 0 -1px 0 rgba(56,11,25,.2)}
.section,.table-wrap,.panelbar,.hero-card,.status-card,.panel-card,.delete-card,.progress-wrap,.login-card,.modal,.note{border-color:rgba(255,255,255,.28)!important;background:linear-gradient(180deg,rgba(255,255,255,.4),rgba(220,236,245,.18))!important;backdrop-filter:blur(18px) saturate(150%);box-shadow:var(--shadow-soft)!important}
.section{padding:15px 17px 11px}
.title{color:#143149}
.hero-card,.status-card,.delete-card,.panel-card{box-shadow:0 16px 30px rgba(18,47,72,.12),inset 0 1px 0 rgba(255,255,255,.34)!important}
.hero-label,.status-card .k,.delete-card .k,.panelbar-title,.panel-manager-sub,.panel-card-url,.panel-card-meta,.panel-schedule-time,.status-note,.cell-sub,.note,.panel-toggle,.login-card p{color:#537083}
.hero-value,.status-card .v,.delete-card .v,.panel-card-title,.panel-schedule-kind,.cell-main{color:#10283c}
.hero-sub,.status-card .s,.delete-card .s{color:#5c778a}
.status-strip{margin-top:12px}
.status-card.ok{border-color:rgba(161,224,207,.52)!important;background:linear-gradient(180deg,rgba(249,255,252,.66),rgba(229,248,239,.28))!important}
.status-card.warn{border-color:rgba(244,208,170,.5)!important;background:linear-gradient(180deg,rgba(255,250,244,.7),rgba(248,236,215,.32))!important}
.status-card.error{border-color:rgba(241,132,160,.56)!important;background:linear-gradient(180deg,rgba(255,246,248,.72),rgba(255,218,228,.34))!important}
.status-card.off{border-color:rgba(216,226,234,.52)!important;background:linear-gradient(180deg,rgba(250,252,254,.68),rgba(230,237,243,.24))!important}
.table-wrap{background:linear-gradient(180deg,rgba(251,254,255,.46),rgba(221,236,245,.18))!important}
thead th{background:linear-gradient(180deg,rgba(235,246,253,.94),rgba(215,232,243,.72));border-bottom-color:rgba(183,207,224,.48);color:#4a677c}
tbody td{border-bottom-color:rgba(190,213,228,.34);background:rgba(247,251,254,.6)}
tbody tr:hover td{background:rgba(255,255,255,.78)}
tbody tr.sel td{background:rgba(211,232,246,.76)}
.field label{color:#466274}
.field input,.field select,.field textarea{border-color:rgba(255,255,255,.34);background:rgba(249,252,255,.68);box-shadow:inset 0 1px 0 rgba(255,255,255,.55),0 8px 18px rgba(25,59,88,.05)}
.field input:focus,.field select:focus,.field textarea:focus{border-color:rgba(104,176,236,.64);box-shadow:0 0 0 4px rgba(105,180,244,.14),inset 0 1px 0 rgba(255,255,255,.62)}
.progress-bar-outer{background:rgba(205,224,236,.64)}
.progress-bar-inner{background:linear-gradient(90deg,#86cff5,#4b84b9)}
.progress-text,.panelbar-note{color:#5b7488}
.progress-text b{color:#163149}
.progress-stats .ps-item{background:rgba(248,252,255,.54);border-color:rgba(200,219,231,.44)}
.ps-item.bad{background:rgba(255,237,242,.72);border-color:rgba(243,169,187,.44);color:#b24b6e}
.panelbar{background:linear-gradient(180deg,rgba(244,250,254,.44),rgba(225,238,246,.18))!important}
.paneltab{border-color:rgba(255,255,255,.32);background:linear-gradient(180deg,rgba(255,255,255,.56),rgba(220,236,245,.26));color:#14314a;box-shadow:0 8px 18px rgba(24,56,82,.1),inset 0 1px 0 rgba(255,255,255,.34)}
.paneltab:hover{border-color:rgba(142,189,221,.5);background:linear-gradient(180deg,rgba(255,255,255,.7),rgba(226,239,247,.34))}
.paneltab.active{background:linear-gradient(180deg,rgba(86,150,198,.96),rgba(37,86,125,.96));border-color:rgba(198,230,254,.3);color:#f7fbff;box-shadow:0 16px 28px rgba(24,56,82,.2),inset 0 1px 0 rgba(255,255,255,.22)}
.section-nav-wrap{background:linear-gradient(180deg,rgba(239,247,252,.74),rgba(239,247,252,0));backdrop-filter:blur(12px) saturate(138%)}
.section-nav-btn{border-color:rgba(255,255,255,.32);background:linear-gradient(180deg,rgba(255,255,255,.58),rgba(220,236,245,.24));color:#14314a;box-shadow:0 10px 22px rgba(24,56,82,.1),inset 0 1px 0 rgba(255,255,255,.34)}
.section-nav-btn:hover{border-color:rgba(142,189,221,.5);background:linear-gradient(180deg,rgba(255,255,255,.74),rgba(226,239,247,.34))}
.section-nav-btn.active{background:linear-gradient(180deg,rgba(86,150,198,.96),rgba(37,86,125,.96));border-color:rgba(198,230,254,.3);color:#f7fbff;box-shadow:0 16px 28px rgba(24,56,82,.2),inset 0 1px 0 rgba(255,255,255,.22)}
.context-card{border-color:rgba(255,255,255,.28);background:linear-gradient(180deg,rgba(255,255,255,.44),rgba(220,236,245,.18));backdrop-filter:blur(18px) saturate(150%);box-shadow:0 16px 30px rgba(18,47,72,.12),inset 0 1px 0 rgba(255,255,255,.34)}
.context-card .k{color:#557284}
.context-card .v{color:#14314a}
.context-card .s{color:#5f788b}
.panel-badge{border-color:rgba(255,255,255,.3);background:rgba(248,252,255,.52);color:#35546a}
.panel-badge.active{background:rgba(226,241,252,.74);border-color:rgba(144,198,233,.44);color:#20547a}
.panel-badge.ok{background:rgba(235,248,240,.78);border-color:rgba(163,221,201,.46);color:#2c6f54}
.panel-badge.off{background:rgba(241,246,249,.7);border-color:rgba(210,223,232,.5);color:#607a8e}
.panel-schedule-item{border-color:rgba(255,255,255,.28);background:linear-gradient(180deg,rgba(250,253,255,.62),rgba(224,238,247,.28))}
.panel-card.active{box-shadow:0 18px 34px rgba(24,56,82,.16),inset 0 1px 0 rgba(255,255,255,.38)!important}
.delete-card .v{color:#17324b}
.status-chip{border-color:transparent;box-shadow:inset 0 1px 0 rgba(255,255,255,.36)}
.status-active{background:rgba(232,248,240,.82);color:#2a7356;border-color:rgba(160,221,200,.48)}
.status-closed{background:rgba(240,245,249,.8);color:#5b7182;border-color:rgba(200,215,226,.5)}
.status-standby{background:rgba(238,242,254,.82);color:#5a68a6;border-color:rgba(200,206,244,.54)}
.status-invalid_401{background:rgba(255,234,240,.84);color:#c24b6f;border-color:rgba(243,173,192,.52)}
.status-invalid_quota{background:rgba(255,244,232,.84);color:#be7a2e;border-color:rgba(239,203,156,.54)}
.status-unknown{background:rgba(234,242,255,.84);color:#3f6999;border-color:rgba(182,205,238,.54)}
.statusbar{border-top-color:rgba(255,255,255,.22);background:linear-gradient(180deg,rgba(245,250,254,.48),rgba(225,238,246,.2));color:#597284}
.modal-mask{background:rgba(13,27,41,.22);backdrop-filter:blur(10px);z-index:1200}
.modal pre{background:rgba(249,252,255,.72);border-color:rgba(201,220,231,.52)}
.login-mask{background:rgba(231,241,247,.38);backdrop-filter:blur(14px)}
.login-card h2{color:#163149}
@keyframes ambientShift{from{transform:scale(1.05) translate3d(-1.25%,0,0)}to{transform:scale(1.08) translate3d(1.25%,-1%,0)}}
@media (max-width:980px){.headline{max-width:100%}.toolbar{width:100%}.toolbar .btn{flex:1 1 160px}}
@media (max-width:720px){body::before{inset:-8%}body::after{backdrop-filter:blur(12px) saturate(118%)}.window{margin:10px}.topline{padding:16px 16px 12px}.headline{gap:10px}.scene-bar{align-items:flex-start;flex-direction:column}.scene-picker{width:100%}.scene-chip{flex:1 1 calc(50% - 8px);justify-content:center}#summaryLine{font-size:18px}.toolbar .btn{flex:1 1 calc(50% - 10px)}}
</style></head><body data-scene="alpine">
<div class="login-mask" id="loginMask">
<div class="login-card">
<h2>登录系统</h2>
<p id="loginLead">请输入账号和密码后继续</p>
<div class="field" style="margin-bottom:10px"><label style="min-width:60px">账号</label><input id="loginUser" maxlength="128" autocomplete="username"></div>
<div class="field" style="margin-bottom:10px"><label style="min-width:60px">密码</label><input id="loginPass" type="password" maxlength="256" autocomplete="current-password"></div>
<div class="field" id="loginOtpRow" style="margin-bottom:10px;display:none"><label style="min-width:60px">动态码</label><input id="loginOtp" maxlength="8" inputmode="numeric" autocomplete="one-time-code" placeholder="6位验证码"></div>
<div class="err" id="loginErr"></div>
<div style="display:flex;gap:8px"><button class="btn" id="btnDoLogin">登录</button><button class="btn" id="btnLoginClear" type="button">清空</button></div>
<div class="note" id="loginHint" style="margin-top:10px;display:none"></div>
</div></div>
<div class="window">
<div class="topline"><div class="headline"><div id="summaryLine">加载中...</div><div class="scene-bar"><div class="scene-label">壁纸氛围</div><div class="scene-picker" id="scenePicker"></div></div></div><div class="toolbar"><button class="btn" id="btnRefreshTop">刷新账号列表</button><button class="btn" id="btnHelp">使用说明</button><button class="btn danger" id="btnLogout">退出登录</button></div></div>
<div class="hero-strip"><div class="hero-grid" id="heroGrid"></div><div class="status-strip" id="statusStrip"></div></div>
<div class="panelbar" id="panelBar"><div class="panelbar-title">当前 CPA 工作区</div><div class="paneltabs" id="panelTabs"></div><div class="note panelbar-note" id="panelScopeLine">手动操作默认只作用当前面板；自动调度仍会按所有启用面板执行。</div></div>
<div class="section-nav-wrap"><div class="section-nav" id="sectionNav"></div></div>
<div class="section section-anchor" id="tokenRescueSection">
<div class="title-row"><div><div class="title">Codex Token 急救</div><div class="panel-manager-sub">不改 CPA 容器；从 Cleaner 通过 SSH 触发当前面板的刷新急救，带 Canary、熔断、备份和坏 token 隔离。</div></div><div class="title-actions"><button class="btn soft" id="btnTokenRescueStatus">守护状态</button><button class="btn soft" id="btnTokenRescueScan">扫描候选</button></div></div>
<div class="row token-rescue-controls">
<div class="field s2"><label>阈值天数</label><input id="tokenRescueThreshold" type="number" min="0" max="365" step="0.5" value="3"></div>
<div class="field s2"><label>Canary 个数</label><input id="tokenRescueCanary" type="number" min="1" max="50" value="5"></div>
<div class="field s2"><label>本次上限</label><input id="tokenRescueMaxBatch" type="number" min="1" max="500" value="50"></div>
<div class="field s2"><label>防重复小时</label><input id="tokenRescueMinAge" type="number" min="0" max="720" step="1" value="24"></div>
<label class="token-rescue-check s3"><input id="tokenRescueInstallFirst" type="checkbox" checked>执行前同步远端急救脚本</label>
</div>
<div class="token-rescue-actions">
<button class="btn" id="btnTokenRescueRun">早救当前面板</button>
<button class="btn" id="btnTokenRescueTakeover">接管强刷当前面板</button>
<button class="btn danger" id="btnTokenRescueDead">死亡账号强救</button>
<button class="btn soft" id="btnTokenRescueSelected">急救选中账号</button>
</div>
<div class="note" id="tokenRescueLine">建议先“扫描候选”。“接管强刷当前面板”会无视到期时间、按本次上限单线程刷新活跃账号，并跳过防重复小时内已尝试/已成功的账号。</div>
<pre class="token-rescue-output" id="tokenRescueOutput"></pre>
</div>
<div class="section section-anchor" id="panelManagementSection">
<div class="title-row">
<div><div class="title">面板管理</div><div class="panel-manager-sub" id="panelManagerSummary">用卡片管理你的工作区，不再直接编辑 JSON。</div></div>
<div class="title-actions"><button class="btn soft" id="btnSaveConfig">保存当前设置</button><button class="btn soft" id="btnToggleSettings">展开高级设置</button><button class="btn" id="btnPanelAdd">新增面板</button></div>
</div>
<div class="panel-manager" id="panelManagerList"></div>
<div class="note" id="panelManagerHint">新增和编辑面板时只处理基础连接信息；详细并发、筛选和自动调度策略可在“高级设置”里针对当前工作区调整。</div>
</div>
<div class="settings-shell collapsed section-anchor" id="settingsShell">
<div class="section" id="advancedSettingsSection"><div class="title">连接与检测参数</div><div class="row">
<textarea id="panels_json" style="display:none"></textarea>
<div class="field s6"><label>管理端地址 (base_url)</label><input id="base_url" placeholder="https://your-cliproxy-host"></div>
<div class="field s6"><label>访问令牌 (token / cpa_password)</label><input id="token" type="password"></div>
<div class="field s2"><label>401 检测并发</label><input id="workers" type="number"></div>
<div class="field s2" style="display:none"><label>额度检测并发</label><input id="quota_workers" type="number"></div>
<div class="field s2"><label>删除并发</label><input id="delete_workers" type="number"></div>
<div class="field s2"><label>关闭并发</label><input id="close_workers" type="number"></div>
<div class="field s2"><label>恢复并发</label><input id="enable_workers" type="number"></div>
<div class="field s2"><label>重试次数</label><input id="retries" type="number"></div>
<div class="field s2"><label>超时秒</label><input id="timeout" type="number"></div>
<div class="field s2" style="display:none"><label>周额度阈值 (%)</label><input id="weekly_quota_threshold" type="number"></div>
<div class="field s2" style="display:none"><label>5 小时额度阈值 (%)</label><input id="primary_quota_threshold" type="number"></div>
<div class="field s2" style="display:none"><label>活跃账号目标数</label><input id="auto_keep_active_count" type="number"></div>
<div class="field s3"><label>账号类型筛选</label><input id="target_type"></div>
<div class="field s3"><label>Provider 筛选</label><input id="provider"></div>
<div class="field s6"><label>ChatGPT Account ID (可选)</label><input id="chatgpt_account_id"></div>
<div class="s6 note" style="color:#a45a18">当前额度策略以本地状态库和优先级分层为准：401 保持停用核查；额度耗尽账号会按配置执行“关闭 / 删除 / 仅标记降级”，避免继续冲击前沿窗口。</div>
</div></div>
<div class="section"><div class="title">自动调度设置</div><div class="row">
<div class="field s2" style="display:none"><label>巡检间隔 (分钟)</label><input id="auto_check_interval_minutes" type="number"></div>
<div class="field s2"><label>401 账号处理</label><select id="auto_401_action"><option value="mark">仅标记/最低优先级（固定）</option></select></div>
<div class="field s2" style="display:none"><label>额度耗尽账号处理</label><select id="auto_quota_action"><option value="close">关闭</option><option value="delete">删除</option><option value="mark">仅标记</option></select></div>
<div class="field s4" style="display:none"><label><input id="auto_allow_closed_scan" type="checkbox" style="width:auto;height:auto">不足时允许从已关闭账号补齐</label></div>
<div class="field s4"><label><input id="auto_recover_quota_reset" type="checkbox" style="width:auto;height:auto">额度重置后自动尝试恢复</label></div>
<div class="s4" style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn" id="btnManualPatrol">立即执行一轮</button><button class="btn" id="btnAutoStart">启动自动调度</button><button class="btn" id="btnAutoStop">停止</button></div>
</div><div class="note" style="color:#a45a18">自动调度采用低风险节拍：默认不自动执行大巡检/401主动巡检（仅保留手动按钮），每 5 分钟读取 CPA“有问题凭证”并处理（401保持启用并降到最低优先级、额度耗尽下调优先级）；发现层缺 reset_at 账号只做 4 小时一次、每面板默认 25 个、低并发的慢探测；每天 04:10 执行一次 priority-only 轻量同步。到达 reset 时间后，再单独执行“到点恢复检查”。</div><div class="note" id="autoLine">自动调度状态: 未启动</div></div>
</div>
<div class="section section-anchor" id="insightsSection">
<div class="title-row"><div><div class="title">数据大盘</div><div class="panel-manager-sub" id="insightsScope">账号状态、优先级分层与 401 核查概览。</div></div><div class="title-actions"><button class="btn soft" id="btnToggleDetails">展开详细数据</button></div></div>
<div class="insights-grid">
<div class="chart-card" id="healthChartCard"></div>
<div class="chart-card" id="priorityChartCard"></div>
<div class="chart-card" id="issueChartCard"></div>
<div class="chart-card" id="opsChartCard"></div>
<div class="chart-card" id="emailDomainChartCard"></div>
<div class="chart-card wide" id="email401ChartCard"></div>
</div>
</div>
<div class="section section-anchor" id="deleteStatsSection"><div class="title-row"><div class="title">401统计</div><div class="title-actions"><button class="btn soft" id="btnExportCredentialIssue">导出全部过期</button><button class="btn soft" id="btnExportDeactivated">导出全部 deactive</button></div></div>
<div class="delete-stats" id="deleteStatsGrid"></div>
<div class="note" id="deleteStatsLine">统计加载中...</div>
<div class="note" id="deleteStatsRecent" style="margin-top:6px"></div>
</div>
<div class="section section-anchor" id="priorityStatsSection"><div class="title">优先级分层</div>
<div class="delete-stats" id="priorityStatsGrid"></div>
<div class="note" id="priorityStatsLine">优先级统计加载中...</div>
</div>
<div class="section section-anchor" id="filtersSection"><div class="title">筛选与搜索</div><div class="row">
<div class="field s4"><label>关键词</label><input id="keyword" placeholder="账号/邮箱/错误信息"></div>
<div class="field s2"><label>状态筛选</label><select id="statusFilter"><option value="all">全部</option><option value="standby">备用 / 已停用(备用)</option><option value="active">活跃</option><option value="unknown">未知</option><option value="closed">已停用(普通)</option><option value="invalid_401">401相关 / 已停用(401)</option><option value="invalid_quota">优先级低层</option><option value="discovery_injected">发现入轮询</option><option value="discovery_cooldown">发现冷却/后移</option></select></div>
<div class="s6 note">提示: 当前页面默认作为展示看板；双击表格行仍可勾选，手动批量操作已折叠在下方。切换上方 CPA 工作区后，参数和列表会跟着切换。</div></div></div>
<div class="section section-anchor actions-section collapsed" id="actionsSection">
<div class="title-row action-summary"><div><div class="title">手动批量操作</div><div class="panel-manager-sub">默认折叠，主面板保持纯展示；需要人工处理时再展开。</div></div><button class="btn soft" id="btnToggleActions">展开操作</button></div>
<div class="note" id="actionLine">就绪</div>
<div class="actions-fold" id="actionsFold">
<div class="ops"><button class="btn" id="btnSelectAll">全选</button><button class="btn" id="btnSelectNone">取消全选</button><button class="btn" id="btnCheck401">检测401无效</button><button class="btn" id="btnCheckQuota">检测额度</button><button class="btn" id="btnCheckAll">检测（401+额度）</button><button class="btn" id="btnFrontierQuota">处理有问题凭证</button><button class="btn" id="btnQuotaRecheckDue">到点恢复检查</button><button class="btn" id="btnDiscoveryQuotaProbe">发现层慢探测</button><button class="btn" id="btn401Rescue">401救援复查</button><button class="btn soft" id="btnDbSync">同步状态库</button><button class="btn" id="btnClose">关闭选中账号</button><button class="btn" id="btnRecover">恢复已关闭</button><button class="btn" id="btnAddStandby">加入备用池</button><button class="btn" id="btnRemoveStandby">备用转活跃</button><button class="btn danger" id="btnDelete">永久删除</button></div>
<div class="note" style="color:#a45a18">这些是低频人工维护按钮，已折叠以避免干扰看板；“401救援复查”会按队列到期账号执行，先触发 CPA 刷新/重取 AT；仍为 401 则继续保留启用并最低优先级等待下轮。</div>
<div class="progress-wrap" id="progressWrap">
<div class="progress-text" id="progressText">准备中...</div>
<div class="progress-bar-outer"><div class="progress-bar-inner" id="progressBar" style="width:0%"></div></div>
<div class="progress-text" id="progressDetail"></div>
<div class="progress-stats" id="progressStats"></div>
</div>
</div></div>
<div class="table-wrap section-anchor" id="accountsTableSection"><div class="scroll"><table><thead><tr><th class="select-col" style="width:42px">#</th><th style="width:320px">账号 / 邮箱</th><th style="width:120px">状态</th><th style="width:140px">优先级</th><th>额度详情</th><th style="width:290px">错误信息</th></tr></thead><tbody id="rowsBody"></tbody></table></div></div>
<div class="statusbar"><div id="footLeft">显示 0 / 0 个账号</div><div>HsMirageAI小站:ai.hsnb.fun</div></div></div>
<div class="modal-mask" id="helpMask"><div class="modal"><h3>使用说明</h3><pre>1. 单面板可直接填写 base_url 和 token；多面板请在“面板管理”里新增工作区。
2. 双击表格行可勾选/取消；也可以用全选按钮。
3. 本页的优先级、额度低层、恢复检查都以本地状态库为准，不再只看临时页面行状态。
4. 大巡检默认不自动执行，只保留“立即执行一轮/手动大巡检”按钮，避免高风险批量探测。
5. 有问题凭证处理：每 5 分钟读取一次 CPA 自己标记的 error/unavailable 凭证，不再主动扫前沿窗口；识别到 401 会停用并进入 401 救援队列，识别到额度耗尽只下调 priority 等待恢复。
6. 每日优先级同步：每天 04:10 只重算/写入 priority，不做 401/额度主动探测；到点恢复检查只复查已知额度低层、且 reset 时间已到的账号。
7. 发现层慢探测：只针对已经入 D 桶、仍缺 reset_at、且满足年龄/重试间隔的健康待发现账号，小批量低并发查询额度来补齐 reset_at。
8. 401持续救援：标记的401账号会进入救援队列，每天通过 CPA 复查/尝试重新获取 AT；恢复则自动启用，仍401则保留在最低优先级继续由 CPA 接管。
9. 账号动作支持关闭、恢复、加入/移出备用、永久删除。
10. 自动调度不再做活跃池补位或自动池管理；额度部分改成“记录 + 按策略处理 + 到点重检 + 慢探测补 reset_at”。
11. 所有耗时操作都会显示进度条、预计剩余时间和实时统计。
12. 多面板模式下，上方标签切换的是“当前工作区”；手动操作默认只针对当前面板，自动调度仍按所有启用面板执行。
13. Token 急救在 Cleaner/SSH 层执行，不改 CPA 容器；“接管强刷当前面板”可无视到期时间分批刷新，“死亡账号强救”只处理已停用账号；两者都带防重复、Canary、熔断和隔离。
14. 连接、并发和自动调度等详细设置默认折叠，按需展开“高级设置”即可。</pre><div style="text-align:right"><button class="btn" id="btnHelpClose">关闭</button></div></div></div>
<div class="modal-mask" id="panelEditorMask"><div class="modal panel-editor">
<h3 id="panelEditorTitle">新增工作区</h3>
<div class="row">
<div class="field s4"><label>面板名称</label><input id="panelEditName" maxlength="80" placeholder="例如 Team池"></div>
<div class="field s6"><label>管理端地址</label><input id="panelEditBaseUrl" maxlength="300" placeholder="https://panel.example.com"></div>
<div class="field s2"><label>是否启用</label><select id="panelEditEnabled"><option value="true">启用</option><option value="false">停用</option></select></div>
<div class="field" style="grid-column:1/-1"><label style="min-width:72px">访问令牌</label><input id="panelEditToken" type="password" maxlength="300" placeholder="token / cpa_password"></div>
</div>
<div class="note">这里可以直接改这个工作区的自动调度策略。保存成功后，如果自动调度正在运行，下一次执行会按这次保存后的版本重算。</div>
<div class="row">
<div class="field s3" style="display:none"><label>巡检间隔(分钟)</label><input id="panelEditAutoInterval" type="number" min="1"></div>
<div class="field s3"><label>401 处理</label><select id="panelEditAuto401"><option value="mark">仅标记/最低优先级（固定）</option></select></div>
<div class="field s3" style="display:none"><label>额度处理</label><select id="panelEditAutoQuota"><option value="close">关闭</option><option value="delete">删除</option><option value="mark">仅标记</option></select></div>
<div class="field s3" style="display:none"><label>活跃目标数</label><input id="panelEditAutoTarget" type="number" min="0"></div>
<div class="field s6" style="display:none"><label><input id="panelEditAutoAllowClosed" type="checkbox" style="width:auto;height:auto">不足时允许从已关闭账号补齐</label></div>
<div class="field s6" style="display:none"><label><input id="panelEditAutoRecoverQuota" type="checkbox" style="width:auto;height:auto">额度重置后自动尝试恢复</label></div>
<div class="field s6 note" style="color:#a45a18">当前工作区的自动调度固定为：默认不自动大巡检/401主动巡检、每 5 分钟处理 CPA 有问题凭证、每天 04:10 priority-only 同步，并保留到点恢复检查与401持续救援。</div>
</div>
<div class="err" id="panelEditorErr"></div>
<div style="display:flex;justify-content:flex-end;gap:8px"><button class="btn soft" id="btnPanelEditorCancel" type="button">取消</button><button class="btn" id="btnPanelEditorSave" type="button">保存工作区</button></div>
</div></div>
<script>
const QUOTA_CHECKS_ENABLED=true;
const QUOTA_DISABLED_MESSAGE="额度查询已临时下线，避免继续触发封禁。";
const IDS=["base_url","token","target_type","provider","workers","quota_workers","delete_workers","close_workers","enable_workers","timeout","retries","weekly_quota_threshold","primary_quota_threshold","chatgpt_account_id","auto_check_interval_minutes","auto_401_action","auto_quota_action","auto_keep_active_count"];
const NUM=new Set(["workers","quota_workers","delete_workers","close_workers","enable_workers","timeout","retries","weekly_quota_threshold","primary_quota_threshold","auto_check_interval_minutes","auto_keep_active_count"]);
const SEL=new Set();let ROWS=[];let SUM={total:0,active:0,unknown:0,closed:0,standby:0,invalid_401:0,invalid_quota:0,panels:0};let FULL_CONFIG={};let ACTIVE_PANEL_ID="";let AUTO_STATE={};
let PANEL_SWITCH_REQ=0;
let DELETE_STATS={tracking_started_at:0,global:{last_24h:0,last_7d:0,total:0,review_count:0,rescue_due:0,rescue_retry_later:0,rescue_over_7d:0,rescue_attempts:0,next_rescue_at:0,rescue_by_status:{},review_by_reason:{token_expired:0,invalid_session:0,credential_issue:0,deactivated:0,other_401:0,unknown:0},by_source:{manual_delete:0,auto_401_delete:0,auto_401_close:0,auto_401_mark:0,auto_401_rescue_archive:0,auto_quota_delete:0},last_event:null},panels:{},recent_events:[],recent_review_entries:[]};
let PRIORITY_STATS={updated_at:0,global:{d0:0,d1:0,d2:0,d3:0,d4:0,d5:0,d6:0,reset_at_missing:0,reset_at_missing_injected:0,discovery_cooldown:0,quota_exhausted:0,invalid_401:0,tracked:0},panels:{}};
let DB_STATE={global:{db_path:"",total:0,present_remote:0,missing_remote:0,enabled:0,standby:0,invalid_401:0,quota_exhausted:0,usage_missing:0,panels:0},panels:{}};
let QUOTA_STATS={updated_at:0,global:{invalid_quota:0,pending_recovery:0,reset_known:0,due_now:0,standby_quota:0,next_reset_at:0,next_recovery_at:0,auto_recover_enabled:false},panels:{}};
let EMAIL_STATS={updated_at:0,next_refresh_at:0,refresh_interval_seconds:43200,global:{total:0,domain_count:0,invalid_count:0,reset_unknown:0,discovery_injected:0,domains:[],invalid:[]},panels:{}};
let AUTO_SCHEDULE={running:false,panels:{}};
let DELETE_STATS_RENDER_KEY="";
let STATUS_STRIP_RENDER_KEY="";
let PRIORITY_STATS_RENDER_KEY="";
let QUOTA_STATS_RENDER_KEY="";
let INSIGHTS_RENDER_KEY="";
let LAST_PROGRESS_OP="";
let SETTINGS_COLLAPSED=true;
let ACTIONS_COLLAPSED=true;
let DETAILS_COLLAPSED=true;
let PANEL_EDITOR_ID="";
const AUTH={enabled:false,authenticated:false,otp_required:false,otp_digits:6};
const esc=t=>String(t??"").replace(/[&<>\"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
const WALLPAPER_SCENES=[{id:"alpine",label:"雪山湖泊",hint:"冷冽通透",credit:"Eva Lake · Unsplash"},{id:"louise",label:"澄蓝高湖",hint:"晴空层次更明快",credit:"Lake Louise · Unsplash"},{id:"glacier",label:"冰川晨雾",hint:"柔和又有空间感",credit:"Glacier Morning · Unsplash"}];
const SECTION_NAV_ITEMS=[{id:"tokenRescueSection",label:"Token急救"},{id:"panelManagementSection",label:"面板管理"},{id:"settingsShell",label:"高级设置"},{id:"insightsSection",label:"数据大盘"},{id:"deleteStatsSection",label:"401统计"},{id:"priorityStatsSection",label:"账号分层"},{id:"filtersSection",label:"筛选"},{id:"actionsSection",label:"手动操作"},{id:"accountsTableSection",label:"账号列表"}];
let ACTIVE_SECTION_NAV="";
function sceneExists(sceneId){return WALLPAPER_SCENES.some(scene=>scene.id===sceneId)}
function currentSceneId(){return sceneExists(document.body.dataset.scene)?document.body.dataset.scene:WALLPAPER_SCENES[0].id}
function renderScenePicker(){const box=document.getElementById("scenePicker");if(!box)return;const active=currentSceneId();box.innerHTML=WALLPAPER_SCENES.map(scene=>`<button class="scene-chip${scene.id===active?" active":""}" type="button" data-scene="${scene.id}" title="${esc(scene.credit)} · ${esc(scene.hint)}">${esc(scene.label)}</button>`).join("")}
function applyScene(sceneId,persist=true){const next=sceneExists(sceneId)?sceneId:WALLPAPER_SCENES[0].id;document.body.dataset.scene=next;renderScenePicker();if(!persist)return;try{window.localStorage.setItem("cliproxy-wallpaper-scene",next)}catch(_){}} 
function initScenePicker(){const box=document.getElementById("scenePicker");if(!box)return;box.addEventListener("click",e=>{const btn=e.target.closest("[data-scene]");if(!btn)return;applyScene(btn.dataset.scene||"")});let saved="";try{saved=window.localStorage.getItem("cliproxy-wallpaper-scene")||""}catch(_){saved=""}applyScene(saved||WALLPAPER_SCENES[0].id,false)}
function setSectionNavActive(id){ACTIVE_SECTION_NAV=id||"";document.querySelectorAll(".section-nav-btn[data-target]").forEach(btn=>btn.classList.toggle("active",btn.dataset.target===ACTIVE_SECTION_NAV))}
function isDetailSection(id){return id==="deleteStatsSection"||id==="priorityStatsSection"||id==="filtersSection"||id==="accountsTableSection"}
function renderSectionNav(){const wrap=document.getElementById("sectionNav");if(!wrap)return;const items=SECTION_NAV_ITEMS.filter(item=>!(item.id==="actionsSection"&&ACTIONS_COLLAPSED)&&!(DETAILS_COLLAPSED&&isDetailSection(item.id)));wrap.innerHTML=items.map(item=>`<button class="section-nav-btn${item.id===ACTIVE_SECTION_NAV?" active":""}" type="button" data-target="${item.id}">${esc(item.label)}</button>`).join("")}
function visibleSectionNavItems(){return SECTION_NAV_ITEMS.filter(item=>{const el=document.getElementById(item.id);if(!el)return false;if(item.id==="settingsShell"&&SETTINGS_COLLAPSED)return false;if(item.id==="actionsSection"&&ACTIONS_COLLAPSED)return false;if(DETAILS_COLLAPSED&&isDetailSection(item.id))return false;return el.offsetParent!==null})}
function ensureSectionOpen(id){if(id==="settingsShell"&&SETTINGS_COLLAPSED){SETTINGS_COLLAPSED=false;renderSettingsVisibility()}if(isDetailSection(id)&&DETAILS_COLLAPSED){DETAILS_COLLAPSED=false;renderDetailsVisibility()}}
function scrollToSection(id){ensureSectionOpen(id);const el=document.getElementById(id);if(!el)return;const top=Math.max(0,window.scrollY+el.getBoundingClientRect().top-132);window.scrollTo({top,behavior:"smooth"});setSectionNavActive(id)}
function syncSectionNavActive(){const items=visibleSectionNavItems();if(!items.length)return;let active=items[0].id;for(const item of items){const el=document.getElementById(item.id);if(!el)continue;if(el.getBoundingClientRect().top<=160)active=item.id}setSectionNavActive(active)}
function renderContextRibbon(){const box=document.getElementById("contextRibbon");if(!box)return;const panel=currentPanel();const filtered=frows();const panelRows=currentPanelRows();const dbBucket=activeDbBucket();const quotaBucket=activeQuotaBucket();const nextTask=allScheduledTasks()[0]||null;const totalInScope=panel?panelRows.length:(SUM.total||ROWS.length);const cards=[{label:"当前视角",value:panel?(panel.name||panel.id):"全部面板",sub:panel?"手动操作只作用当前工作区":"当前是全局汇总视角"},{label:"当前筛选",value:`${filtered.length} / ${totalInScope}`,sub:ACTIONS_COLLAPSED?"展示模式下不启用勾选":(SEL.size?`已勾选 ${SEL.size} 个账号`:"双击表格行可勾选账号")},{label:"异常概况",value:`401 ${Number(dbBucket.invalid_401||0)}`,sub:`额度低层 ${Number(quotaBucket.invalid_quota||0)} · 备用 ${Number(dbBucket.standby||0)}`},{label:"下一条任务",value:nextTask?nextRunKindLabel(nextTask.kind):"暂无",sub:nextTask?`${nextTask.panel_name} · ${formatTs(nextTask.at)}`:((AUTO_STATE&&AUTO_STATE.status)||"自动调度未启动")}];box.innerHTML=cards.map(card=>`<div class="context-card"><div class="k">${esc(card.label)}</div><div class="v">${esc(String(card.value))}</div><div class="s">${esc(card.sub)}</div></div>`).join("")}
function showLogin(msg=""){const m=document.getElementById("loginMask");if(m)m.style.display="flex";document.getElementById("loginErr").textContent=msg||""}
function hideLogin(){const m=document.getElementById("loginMask");if(m)m.style.display="none";document.getElementById("loginErr").textContent=""}
function setLoginHint(text){const n=document.getElementById("loginHint");if(!n)return;if(text){n.style.display="block";n.textContent=text}else{n.style.display="none";n.textContent=""}}
function renderLoginState(){const otpRow=document.getElementById("loginOtpRow");if(otpRow)otpRow.style.display=AUTH.otp_required?"flex":"none";const lead=document.getElementById("loginLead");if(lead)lead.textContent=AUTH.otp_required?`请输入账号、密码和 ${AUTH.otp_digits||6} 位动态码后继续`:"请输入账号和密码后继续"}
async function loadAuthState(){const d=await j("/api/auth/state");AUTH.enabled=!!d.enabled;AUTH.authenticated=!!d.authenticated;AUTH.otp_required=!!d.totp_required;AUTH.otp_digits=Number(d.totp_digits||6)||6;renderLoginState();const hints=[];if(d.config_error)hints.push(d.config_error);if(AUTH.otp_required)hints.push(`已启用二步验证，请输入 ${AUTH.otp_digits} 位动态码。`);setLoginHint(hints.join(" "));if(AUTH.enabled&&!AUTH.authenticated)showLogin();else hideLogin();return d}
function dclone(v){return JSON.parse(JSON.stringify(v??{}))}
function isPanelSlugChar(ch){return !!(ch&&/[\p{L}\p{N}]/u.test(ch))}
function panelSlug(v){const text=String(v??"").trim().toLowerCase();let out="";let dashed=false;for(const ch of text){if(isPanelSlugChar(ch)){out+=ch;dashed=false}else if(out&&!dashed){out+="-";dashed=true}}return out.replace(/^-+|-+$/g,"")}
function normalizePanels(panels){if(!Array.isArray(panels))return[];const used=new Set();const out=[];for(let i=0;i<panels.length;i++){const src=panels[i];if(!src||typeof src!=="object")continue;const p={...src};const base=panelSlug(p.id||p.panel_id||p.name||p.label||p.base_url||`panel-${i+1}`)||`panel-${i+1}`;let id=base;let n=2;while(used.has(id)){id=`${base}-${n++}`}used.add(id);p.id=id;p.name=String(p.name||p.panel_name||p.label||`面板${i+1}`);out.push(p)}return out}
function normalizeConfig(c){const cfg=(c&&typeof c==="object")?dclone(c):{};cfg.panels=normalizePanels(cfg.panels);return cfg}
function readPanelsConfig(){const raw=(document.getElementById("panels_json").value||"").trim();if(!raw)return[];let parsed=[];try{parsed=JSON.parse(raw)}catch(e){throw new Error(`多面板 JSON 配置格式错误: ${e.message}`)}if(!Array.isArray(parsed))throw new Error("多面板 JSON 配置必须是数组");return normalizePanels(parsed)}
function configuredPanels(cfg=FULL_CONFIG){return normalizePanels((cfg&&cfg.panels)||[])}
function currentPanel(cfg=FULL_CONFIG){const panels=configuredPanels(cfg);if(!panels.length){ACTIVE_PANEL_ID="";return null}if(!panels.some(p=>p.id===ACTIVE_PANEL_ID))ACTIVE_PANEL_ID=panels[0].id;return panels.find(p=>p.id===ACTIVE_PANEL_ID)||panels[0]}
function panelView(panel,cfg=FULL_CONFIG){const c=normalizeConfig(cfg);const p=panel||{};const auto401=String(p.auto_action_401??p.auto_401_action??c.auto_action_401??c.auto_401_action??"仅标记").trim().toLowerCase();const autoQuota=String(p.auto_action_quota??p.auto_quota_action??c.auto_action_quota??c.auto_quota_action??"关闭").trim().toLowerCase();return{base_url:p.base_url??c.base_url??"",token:p.token??p.cpa_password??c.token??c.cpa_password??"",target_type:p.target_type??c.target_type??"",provider:p.provider??c.provider??"",workers:p.workers??c.workers??0,quota_workers:p.quota_workers??c.quota_workers??0,delete_workers:p.delete_workers??c.delete_workers??0,close_workers:p.close_workers??c.close_workers??0,enable_workers:p.enable_workers??c.enable_workers??0,timeout:p.timeout??c.timeout??0,retries:p.retries??c.retries??0,weekly_quota_threshold:p.weekly_quota_threshold??c.weekly_quota_threshold??0,primary_quota_threshold:p.primary_quota_threshold??c.primary_quota_threshold??0,chatgpt_account_id:p.chatgpt_account_id??c.chatgpt_account_id??"",auto_check_interval_minutes:p.auto_interval_minutes??p.auto_check_interval_minutes??c.auto_interval_minutes??c.auto_check_interval_minutes??0,auto_quota_check_interval_minutes:p.auto_quota_check_interval_minutes??p.quota_check_interval_minutes??c.auto_quota_check_interval_minutes??c.quota_check_interval_minutes??1440,auto_401_action:"mark",auto_quota_action:(autoQuota==="delete"||autoQuota==="del"||autoQuota==="remove"||autoQuota==="删除")?"delete":((autoQuota==="mark"||autoQuota==="only_mark"||autoQuota==="仅标记")?"mark":"close"),auto_keep_active_count:p.auto_keep_active_count??c.auto_keep_active_count??0,auto_allow_closed_scan:!!(p.auto_allow_scan_closed??p.auto_allow_closed_scan??c.auto_allow_closed_scan??c.auto_allow_closed_scan??false),auto_recover_quota_reset:!!(p.auto_recover_quota_reset??c.auto_recover_quota_reset??false),auto_problem_credentials_interval_minutes:Number(p.auto_problem_credentials_interval_minutes??c.auto_problem_credentials_interval_minutes??5)||5,auto_big_patrol_enabled:!!(p.auto_big_patrol_enabled??c.auto_big_patrol_enabled??false),auto_401_patrol_enabled:!!(p.auto_401_patrol_enabled??c.auto_401_patrol_enabled??false),auto_priority_sync_enabled:!!(p.auto_priority_sync_enabled??c.auto_priority_sync_enabled??true),auto_priority_sync_hour:Number(p.auto_priority_sync_hour??c.auto_priority_sync_hour??4)||4,auto_priority_sync_minute:Number(p.auto_priority_sync_minute??c.auto_priority_sync_minute??10)||10,auto_discovery_quota_probe_enabled:!!(p.auto_discovery_quota_probe_enabled??c.auto_discovery_quota_probe_enabled??true),auto_discovery_quota_probe_interval_minutes:Number(p.auto_discovery_quota_probe_interval_minutes??c.auto_discovery_quota_probe_interval_minutes??240)||240,auto_discovery_quota_probe_limit:Number(p.auto_discovery_quota_probe_limit??c.auto_discovery_quota_probe_limit??25)||25,auto_discovery_quota_probe_workers:Number(p.auto_discovery_quota_probe_workers??c.auto_discovery_quota_probe_workers??2)||2,auto_discovery_quota_probe_min_age_hours:Number(p.auto_discovery_quota_probe_min_age_hours??c.auto_discovery_quota_probe_min_age_hours??6)||6,auto_discovery_quota_probe_retry_hours:Number(p.auto_discovery_quota_probe_retry_hours??c.auto_discovery_quota_probe_retry_hours??24)||24,auto_discovery_quota_probe_min_cooldown_days:Number(p.auto_discovery_quota_probe_min_cooldown_days??c.auto_discovery_quota_probe_min_cooldown_days??0)||0}}
function writeFieldValues(source){for(const id of IDS){const e=document.getElementById(id);if(!e)continue;e.value=(source&&source[id]!==undefined&&source[id]!==null)?source[id]:""}document.getElementById("auto_allow_closed_scan").checked=!!(source&&source.auto_allow_closed_scan);document.getElementById("auto_recover_quota_reset").checked=!!(source&&source.auto_recover_quota_reset)}
function readFieldValues(){const out={};for(const id of IDS){const e=document.getElementById(id);if(!e)continue;out[id]=NUM.has(id)?Number(e.value||0):e.value}out.auto_401_action="mark";out.auto_allow_closed_scan=!!document.getElementById("auto_allow_closed_scan").checked;out.auto_recover_quota_reset=!!document.getElementById("auto_recover_quota_reset").checked;return out}
function writePanelsTextarea(cfg=FULL_CONFIG){const panelsEl=document.getElementById("panels_json");if(panelsEl)panelsEl.value=configuredPanels(cfg).length?JSON.stringify(configuredPanels(cfg),null,2):""}
function shortUrl(v){try{const u=new URL(String(v||""));return `${u.protocol}//${u.host}`}catch(_){return String(v||"").replace(/^https?:\/\//,"")||"-"}}
function formatRemaining(ts){const delta=Math.max(0,Number(ts||0)-Math.floor(Date.now()/1000));if(!delta)return"即将执行";if(delta<60)return`${delta} 秒后`;if(delta<3600)return`${Math.floor(delta/60)} 分 ${delta%60} 秒后`;return`${Math.floor(delta/3600)} 小时 ${Math.floor((delta%3600)/60)} 分后`}
function triggerLabel(kind){return({auto_check_401:"401检测",quota_reset_recovery:"到点恢复检查",frontier_quota:"有问题凭证处理",discovery_quota_probe:"发现层慢探测",priority_sync:"每日优先级同步",daily_big_patrol:"大巡检",big_patrol:"大巡检",frontier_quota_check:"有问题凭证处理",manual_patrol:"手动巡检",quota_recovery:"到点恢复检查",rescue_401:"401救援","401_rescue":"401救援"}[String(kind||"")]||"自动任务")}
function renderSettingsVisibility(){const shell=document.getElementById("settingsShell");const btn=document.getElementById("btnToggleSettings");if(shell)shell.classList.toggle("collapsed",!!SETTINGS_COLLAPSED);if(btn)btn.textContent=SETTINGS_COLLAPSED?"展开高级设置":"收起高级设置";renderSectionNav();syncSectionNavActive()}
function panelIndexById(id,cfg=FULL_CONFIG){return configuredPanels(cfg).findIndex(p=>p.id===id)}
function rootPanelDraft(cfg=FULL_CONFIG){return{name:"默认面板",base_url:cfg.base_url||"",token:cfg.token||cfg.cpa_password||"",enabled:true}}
function upsertPanels(nextPanels,activeId=""){const cfg=normalizeConfig(FULL_CONFIG);cfg.panels=normalizePanels(nextPanels);FULL_CONFIG=normalizeConfig(cfg);if(activeId)ACTIVE_PANEL_ID=String(activeId);const panels=configuredPanels(FULL_CONFIG);if(!panels.length){ACTIVE_PANEL_ID=""}else if(!panels.some(p=>p.id===ACTIVE_PANEL_ID)){ACTIVE_PANEL_ID=panels[0].id}writePanelsTextarea(FULL_CONFIG);return FULL_CONFIG}
function scheduleForPanel(panelId){const panels=(AUTO_SCHEDULE&&AUTO_SCHEDULE.panels)||{};return panels[String(panelId||"")]||{next_run_at:0,next_run_kind:"",next_big_patrol_at:0,next_401_run_at:0,next_frontier_run_at:0,next_discovery_quota_probe_at:0,next_recovery_at:0,last_run_at:0,last_401_run_at:0,last_frontier_run_at:0,last_discovery_quota_probe_at:0,next_priority_sync_at:0,last_priority_sync_at:0,enabled:false,task_stack:[]}}
function nextRunKindLabel(kind){return({auto_check_401:"401检测",daily_big_patrol:"大巡检",frontier_quota:"有问题凭证处理",discovery_quota_probe:"发现层慢探测",priority_sync:"每日优先级同步",quota_recovery:"到点恢复检查",big_patrol:"大巡检",frontier_quota_check:"有问题凭证处理",rescue_401:"401救援","401_rescue":"401救援"}[String(kind||"")]||"自动任务")}
function scheduleTaskStack(schedule){const items=Array.isArray(schedule&&schedule.task_stack)?schedule.task_stack.filter(item=>Number(item&&item.at||0)>0):[];if(items.length)return items.slice().sort((a,b)=>Number(a.at||0)-Number(b.at||0));const fallback=[];if(Number(schedule&&schedule.next_401_run_at||0)>0)fallback.push({kind:"auto_check_401",at:Number(schedule.next_401_run_at||0)});if(Number(schedule&&schedule.next_recovery_at||0)>0)fallback.push({kind:"quota_recovery",at:Number(schedule.next_recovery_at||0)});if(Number(schedule&&schedule.next_401_rescue_at||0)>0)fallback.push({kind:"401_rescue",at:Number(schedule.next_401_rescue_at||0)});if(Number(schedule&&schedule.next_frontier_run_at||0)>0)fallback.push({kind:"frontier_quota",at:Number(schedule.next_frontier_run_at||0)});if(Number(schedule&&schedule.next_discovery_quota_probe_at||0)>0)fallback.push({kind:"discovery_quota_probe",at:Number(schedule.next_discovery_quota_probe_at||0)});if(Number(schedule&&schedule.next_priority_sync_at||0)>0)fallback.push({kind:"priority_sync",at:Number(schedule.next_priority_sync_at||0)});if(Number(schedule&&schedule.next_big_patrol_at||0)>0)fallback.push({kind:"big_patrol",at:Number(schedule.next_big_patrol_at||0)});return fallback.sort((a,b)=>Number(a.at||0)-Number(b.at||0))}
function allScheduledTasks(){const panels=configuredPanels();const out=[];for(const panel of panels){const schedule=scheduleForPanel(panel.id);for(const item of scheduleTaskStack(schedule)){out.push({panel_id:panel.id,panel_name:panel.name||panel.id,kind:String(item.kind||""),at:Number(item.at||0)})}}return out.filter(item=>item.at>0).sort((a,b)=>a.at-b.at)}
function panelAutoSummary(panel,cfg=FULL_CONFIG){const view=panelView(panel,cfg);const auto401="401仅标记/最低优先级";const recoverText=view.auto_recover_quota_reset?"到点恢复":"仅手动恢复";const check401Every=Math.max(1,Number(view.auto_check_interval_minutes||240)||240);const auto401Patrol=view.auto_401_patrol_enabled?`401每 ${check401Every} 分钟`:"401主动巡检手动";const prioritySync=view.auto_priority_sync_enabled?`优先级每日 ${String(view.auto_priority_sync_hour||4).padStart(2,"0")}:${String(view.auto_priority_sync_minute??10).padStart(2,"0")}`:"优先级手动";const discoveryProbe=view.auto_discovery_quota_probe_enabled?`发现慢探测每 ${Number(view.auto_discovery_quota_probe_interval_minutes||240)} 分钟/${Number(view.auto_discovery_quota_probe_limit||25)}个`:"发现慢探测关闭";return`${view.auto_big_patrol_enabled?"每日 03:30 大巡检":"大巡检手动"} · ${auto401Patrol} · 有问题凭证每 ${view.auto_problem_credentials_interval_minutes||5} 分钟 · ${discoveryProbe} · ${prioritySync} · 401持续救援 · ${auto401} · ${recoverText}`}
function buildAutoSettingsMessage(panelId){const cfg=FULL_CONFIG;const panels=configuredPanels(cfg);const panel=panels.find(p=>p.id===panelId)||currentPanel(cfg);if(panel){const schedule=scheduleForPanel(panel.id);const summary=panelAutoSummary(panel,cfg);const nextText=Number(schedule.next_run_at||0)>0?`${nextRunKindLabel(schedule.next_run_kind)}将于 ${formatTs(schedule.next_run_at)} 执行`:"自动调度下次启动后按固定节拍执行";if(AUTO_SCHEDULE&&AUTO_SCHEDULE.running)return`已保存「${panel.name}」自动调度设置：${summary}。${nextText}。`;return`已保存「${panel.name}」自动调度设置：${summary}。`}const rootSummary=panelAutoSummary(null,cfg);const rootSchedule=Object.values((AUTO_SCHEDULE&&AUTO_SCHEDULE.panels)||{}).find(item=>Number((item&&item.next_run_at)||0)>0)||Object.values((AUTO_SCHEDULE&&AUTO_SCHEDULE.panels)||{})[0]||{next_run_at:0};const nextText=Number(rootSchedule.next_run_at||0)>0?`${nextRunKindLabel(rootSchedule.next_run_kind)}将于 ${formatTs(rootSchedule.next_run_at)} 执行`:"自动调度下次启动后按固定节拍执行";if(AUTO_SCHEDULE&&AUTO_SCHEDULE.running)return`已保存当前工作区自动调度设置：${rootSummary}。${nextText}。`;return`已保存当前工作区自动调度设置：${rootSummary}。`}
function renderPanelTabs(){const wrap=document.getElementById("panelTabs");const bar=document.getElementById("panelBar");const panels=configuredPanels();if(!panels.length){wrap.innerHTML='<span class="note">当前为单面板模式</span>';bar.style.display="block";document.getElementById("panelScopeLine").textContent="当前为单面板工作区。点击下方“新增面板”后即可切换为多面板管理。";return}const current=currentPanel();wrap.innerHTML=panels.map(p=>`<button class="paneltab${current&&p.id===current.id?" active":""}" data-panel-id="${esc(p.id)}">${esc(p.name||p.id)}</button>`).join("");document.getElementById("panelScopeLine").textContent=`当前工作区: ${(current&&current.name)||"-"}。手动操作只作用这个面板；自动调度仍会按所有启用面板执行。`}
function renderPanelManager(){const list=document.getElementById("panelManagerList");const summary=document.getElementById("panelManagerSummary");const hint=document.getElementById("panelManagerHint");if(!list)return;const panels=configuredPanels();const current=currentPanel();if(!panels.length){const root=rootPanelDraft(FULL_CONFIG);list.innerHTML=`<div class="panel-manager-empty">当前还是单面板模式。你可以继续直接使用当前连接，也可以点击右上角“新增面板”，把它切换成更直观的多面板工作区管理。<br>当前连接: <b>${esc(shortUrl(root.base_url))}</b></div>`;if(summary)summary.textContent="当前为单面板模式，暂未创建独立工作区卡片。";if(hint)hint.textContent="创建第一个面板后，这里会显示卡片式工作区管理；高级设置仍然只编辑当前工作区。";return}list.innerHTML=panels.map(p=>{const currentMark=current&&p.id===current.id;const enabled=p.enabled!==false;const meta=[];meta.push(panelAutoSummary(p));meta.push(enabled?"自动调度可用":"已停用，不参与自动调度");return`<div class="panel-card${currentMark?" active":""}${enabled?"":" disabled"}" data-panel-id="${esc(p.id)}"><div class="panel-card-top"><div><div class="panel-card-title">${esc(p.name||p.id)}</div><div class="panel-badges"><span class="panel-badge${currentMark?" active":""}">${currentMark?"当前工作区":"可切换工作区"}</span><span class="panel-badge ${enabled?"ok":"off"}">${enabled?"已启用":"已停用"}</span></div></div><label class="panel-toggle"><input type="checkbox" data-panel-toggle="enabled" data-panel-id="${esc(p.id)}" ${enabled?"checked":""}>启用</label></div><div class="panel-card-url">${esc(shortUrl(p.base_url))}</div><div class="panel-card-meta">${esc(meta.join(" · "))}</div><div class="panel-card-actions"><button class="btn soft" data-panel-action="switch" data-panel-id="${esc(p.id)}">进入工作区</button><button class="btn soft" data-panel-action="edit" data-panel-id="${esc(p.id)}">编辑设置</button><button class="btn soft" data-panel-action="duplicate" data-panel-id="${esc(p.id)}">复制</button><button class="btn danger" data-panel-action="delete" data-panel-id="${esc(p.id)}">删除</button></div></div>`}).join("");const enabledCount=panels.filter(p=>p.enabled!==false).length;if(summary)summary.textContent=`共 ${panels.length} 个工作区，已启用 ${enabledCount} 个${current?`，当前为 ${current.name}`:""}`;if(hint)hint.textContent="工作区卡片只保留连接、启用状态和维护入口；详细任务顺序不再在主页展开，避免重复展示。"}
function openPanelEditor(id=""){const cfg=applyCurrentWorkspaceToConfig();const panels=configuredPanels(cfg);const editing=panels.find(p=>p.id===id)||null;const seed=!panels.length?rootPanelDraft(cfg):null;const draftPanel=editing||seed||null;const draft=editing?{name:editing.name||"",base_url:editing.base_url||"",token:editing.token||editing.cpa_password||"",enabled:editing.enabled!==false}:{name:(seed&&seed.name)||`面板${panels.length+1}`,base_url:(seed&&seed.base_url)||"",token:(seed&&seed.token)||"",enabled:seed?seed.enabled!==false:true};const view=panelView(draftPanel,cfg);PANEL_EDITOR_ID=editing?editing.id:"";document.getElementById("panelEditorTitle").textContent=editing?"编辑工作区":"新增工作区";document.getElementById("panelEditName").value=draft.name||"";document.getElementById("panelEditBaseUrl").value=draft.base_url||"";document.getElementById("panelEditToken").value=draft.token||"";document.getElementById("panelEditEnabled").value=draft.enabled===false?"false":"true";document.getElementById("panelEditAutoInterval").value=Number(view.auto_check_interval_minutes||1440);document.getElementById("panelEditAuto401").value=view.auto_401_action||"mark";document.getElementById("panelEditAutoQuota").value=view.auto_quota_action||"close";document.getElementById("panelEditAutoTarget").value=Number(view.auto_keep_active_count||0);document.getElementById("panelEditAutoAllowClosed").checked=!!view.auto_allow_closed_scan;document.getElementById("panelEditAutoRecoverQuota").checked=!!view.auto_recover_quota_reset;document.getElementById("panelEditorErr").textContent="";document.getElementById("panelEditorMask").style.display="flex"}
function closePanelEditor(){PANEL_EDITOR_ID="";document.getElementById("panelEditorMask").style.display="none";document.getElementById("panelEditorErr").textContent=""}
async function persistConfig(message="配置已保存"){try{document.getElementById("actionLine").textContent="保存中...";const d=await j("/api/run",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"state",config:rcfg(),active_panel_id:ACTIVE_PANEL_ID||""})});if(d.state)sync(d.state);const finalMessage=typeof message==="function"?message(d.state||null):message;document.getElementById("actionLine").textContent=finalMessage||"配置已保存";return d}catch(e){if(e.code===401){showLogin(e.message);return null}document.getElementById("actionLine").textContent=`失败: ${e.message}`;return null}}
async function savePanelEditor(){const name=(document.getElementById("panelEditName").value||"").trim();const baseUrl=(document.getElementById("panelEditBaseUrl").value||"").trim();const token=(document.getElementById("panelEditToken").value||"").trim();const enabled=document.getElementById("panelEditEnabled").value!=="false";const autoInterval=Math.max(1,Number(document.getElementById("panelEditAutoInterval").value||1440)||1440);const auto401="mark";const autoQuota=document.getElementById("panelEditAutoQuota").value||"close";const autoTarget=Math.max(0,Number(document.getElementById("panelEditAutoTarget").value||0)||0);const autoAllowClosed=!!document.getElementById("panelEditAutoAllowClosed").checked;const autoRecoverQuota=!!document.getElementById("panelEditAutoRecoverQuota").checked;const errEl=document.getElementById("panelEditorErr");if(!name){errEl.textContent="请输入面板名称";return}if(!baseUrl){errEl.textContent="请输入管理端地址";return}if(!/^https?:\/\//i.test(baseUrl)){errEl.textContent="管理端地址必须以 http:// 或 https:// 开头";return}if(!token){errEl.textContent="请输入访问令牌";return}const map401="仅标记";const cfg=applyCurrentWorkspaceToConfig();const panels=configuredPanels(cfg);let activeTarget=PANEL_EDITOR_ID||"";if(PANEL_EDITOR_ID){const idx=panelIndexById(PANEL_EDITOR_ID,cfg);if(idx<0){errEl.textContent="要编辑的面板不存在";return}panels[idx]={...panels[idx],name,base_url:baseUrl,token,cpa_password:token,enabled,id:PANEL_EDITOR_ID,auto_interval_minutes:autoInterval,auto_action_401:map401,auto_action_quota:autoQuota==="delete"?"删除":(autoQuota==="mark"?"仅标记":"关闭"),auto_keep_active_count:autoTarget,auto_allow_scan_closed:autoAllowClosed,auto_recover_quota_reset:autoRecoverQuota}}else{activeTarget=panelSlug(name)||`panel-${panels.length+1}`;panels.push({id:activeTarget,name,base_url:baseUrl,token,cpa_password:token,enabled,auto_interval_minutes:autoInterval,auto_action_401:map401,auto_action_quota:autoQuota==="delete"?"删除":(autoQuota==="mark"?"仅标记":"关闭"),auto_keep_active_count:autoTarget,auto_allow_scan_closed:autoAllowClosed,auto_recover_quota_reset:autoRecoverQuota})}const targetPanelId=activeTarget||PANEL_EDITOR_ID;upsertPanels(panels,activeTarget);renderWorkspaceFields();head();draw();closePanelEditor();await persistConfig(()=>buildAutoSettingsMessage(targetPanelId))}
function applyPanelViewToRoot(cfg,panel){const view=panelView(panel,cfg);Object.assign(cfg,{base_url:view.base_url,token:view.token,cpa_password:view.token,target_type:view.target_type,provider:view.provider,workers:view.workers,quota_workers:view.quota_workers,delete_workers:view.delete_workers,close_workers:view.close_workers,enable_workers:view.enable_workers,timeout:view.timeout,retries:view.retries,weekly_quota_threshold:view.weekly_quota_threshold,primary_quota_threshold:view.primary_quota_threshold,chatgpt_account_id:view.chatgpt_account_id,auto_interval_minutes:view.auto_check_interval_minutes,auto_action_401:"仅标记",auto_action_quota:view.auto_quota_action==="delete"?"删除":(view.auto_quota_action==="mark"?"仅标记":"关闭"),auto_keep_active_count:view.auto_keep_active_count,auto_allow_scan_closed:view.auto_allow_closed_scan,auto_recover_quota_reset:view.auto_recover_quota_reset})}
function renderWorkspaceFields(){const panel=currentPanel();if(panel)writeFieldValues(panelView(panel));else writeFieldValues(panelView(null));renderPanelTabs();renderPanelManager();renderSettingsVisibility()}
function applyCurrentWorkspaceToConfig(){let cfg=normalizeConfig(FULL_CONFIG);cfg.panels=readPanelsConfig();const fields=readFieldValues();if(cfg.panels.length){let panel=currentPanel(cfg);if(!panel)panel=cfg.panels[0]||null;if(panel){Object.assign(panel,{base_url:fields.base_url,token:fields.token,cpa_password:fields.token,target_type:fields.target_type,provider:fields.provider,workers:fields.workers,quota_workers:fields.quota_workers,delete_workers:fields.delete_workers,close_workers:fields.close_workers,enable_workers:fields.enable_workers,timeout:fields.timeout,retries:fields.retries,weekly_quota_threshold:fields.weekly_quota_threshold,primary_quota_threshold:fields.primary_quota_threshold,chatgpt_account_id:fields.chatgpt_account_id,auto_interval_minutes:fields.auto_check_interval_minutes,auto_action_401:"仅标记",auto_action_quota:fields.auto_quota_action==="delete"?"删除":(fields.auto_quota_action==="mark"?"仅标记":"关闭"),auto_keep_active_count:fields.auto_keep_active_count,auto_allow_scan_closed:fields.auto_allow_closed_scan,auto_recover_quota_reset:fields.auto_recover_quota_reset})}}else{Object.assign(cfg,{base_url:fields.base_url,token:fields.token,cpa_password:fields.token,target_type:fields.target_type,provider:fields.provider,workers:fields.workers,quota_workers:fields.quota_workers,delete_workers:fields.delete_workers,close_workers:fields.close_workers,enable_workers:fields.enable_workers,timeout:fields.timeout,retries:fields.retries,weekly_quota_threshold:fields.weekly_quota_threshold,primary_quota_threshold:fields.primary_quota_threshold,chatgpt_account_id:fields.chatgpt_account_id,auto_interval_minutes:fields.auto_check_interval_minutes,auto_action_401:"仅标记",auto_action_quota:fields.auto_quota_action==="delete"?"删除":(fields.auto_quota_action==="mark"?"仅标记":"关闭"),auto_keep_active_count:fields.auto_keep_active_count,auto_allow_scan_closed:fields.auto_allow_closed_scan,auto_recover_quota_reset:fields.auto_recover_quota_reset})}FULL_CONFIG=normalizeConfig(cfg);writePanelsTextarea(FULL_CONFIG);return FULL_CONFIG}
function rcfg(){return applyCurrentWorkspaceToConfig()}
function wcfg(c){FULL_CONFIG=normalizeConfig(c);currentPanel(FULL_CONFIG);writePanelsTextarea(FULL_CONFIG);renderWorkspaceFields()}
function setPanelTabsBusy(busy){document.querySelectorAll("#panelTabs .paneltab").forEach(btn=>{btn.disabled=!!busy})}
function currentPanelRows(){const panel=currentPanel();return panel?ROWS.filter(r=>r.panel_id===panel.id):ROWS}
async function refreshActivePanelData(panelId){const reqId=++PANEL_SWITCH_REQ;const targetId=String(panelId||ACTIVE_PANEL_ID||"");try{const d=await j("/api/run",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"refresh",config:rcfg(),active_panel_id:targetId})});if(reqId!==PANEL_SWITCH_REQ)return;if(d.state)sync(d.state);const panel=currentPanel();document.getElementById("actionLine").textContent=panel?`已切换到 ${panel.name}，${d.message||"刷新完成"}`:(d.message||"刷新完成")}catch(e){if(reqId!==PANEL_SWITCH_REQ)return;if(e.code===401){showLogin(e.message);return}document.getElementById("actionLine").textContent=`失败: ${e.message}`}finally{if(reqId===PANEL_SWITCH_REQ)setPanelTabsBusy(false)}}
async function setActivePanel(id){try{const cfg=applyCurrentWorkspaceToConfig();if(id)ACTIVE_PANEL_ID=String(id);const panel=currentPanel(cfg);SEL.clear();renderWorkspaceFields();head();draw();if(!panel)return;const cached=currentPanelRows().length>0;if(cached){document.getElementById("actionLine").textContent=`已切换到 ${panel.name}（使用本地缓存；需要实时数据可点“刷新账号列表”）`;return}setPanelTabsBusy(true);document.getElementById("actionLine").textContent=`已切换到 ${panel.name}，首次加载该工作区，正在刷新列表...`;await refreshActivePanelData(panel.id)}catch(e){setPanelTabsBusy(false);document.getElementById("actionLine").textContent=`失败: ${e.message}`}}
function isQuotaDisabledRow(r){if(!r)return false;if(!r.disabled)return false;if(String(r.status||"")==="已停用(额度)")return true;const reasonLabel=String(r.disabled_reason_label||"");const reasonSource=String(r.disabled_reason_source||"");return reasonSource==="auto_quota_close"||reasonLabel.includes("额度")}
function isQuotaTrackedRow(r){if(!r)return false;return !!r.quota_exhausted_tracked||String(r.priority_group||"")==="quota_exhausted"||String(r.status_key||"")==="invalid_quota"||isQuotaDisabledRow(r)}
function healthyActiveRows(rows){return(rows||[]).filter(r=>String(r.status_key||"")==="active"&&!isQuotaTrackedRow(r)&&!r.invalid_401)}
function rowMatchesStatusFilter(r,st){const key=String(st||"all");if(key==="all")return true;const statusKey=String(r&&r.status_key||"");if(key==="discovery_injected")return!!(r&&r.reset_at_missing_injected);if(key==="discovery_cooldown")return!!(r&&r.reset_at_missing_injected)&&Number(r.discovery_cooldown_days||0)>0;if(key==="invalid_quota")return isQuotaTrackedRow(r);if(key==="closed")return statusKey==="closed"&&!isQuotaTrackedRow(r);if(key==="active")return statusKey==="active"&&!isQuotaTrackedRow(r);return statusKey===key}
function frows(){const kw=(document.getElementById("keyword").value||"").trim().toLowerCase();const st=document.getElementById("statusFilter").value||"all";const panel=currentPanel();return ROWS.filter(r=>{if(panel&&r.panel_id!==panel.id)return false;if(!rowMatchesStatusFilter(r,st))return false;if(!kw)return true;return[r.panel_name,r.name,r.account,r.status,r.priority_label,r.priority_group,r.usage,r.error,r.disabled_reason_label].join(" ").toLowerCase().includes(kw)})}
function statusBadge(r){const key=String(r&&r.status_key||"unknown");const label=String(r&&r.status||"未知");const quotaTracked=isQuotaTrackedRow(r)&&key!=="invalid_401";const chipKey=quotaTracked?"invalid_quota":key;const chipLabel=quotaTracked&&key==="active"?`${label} · 低层`:label;return`<span class="status-chip status-${esc(chipKey)}">${esc(chipLabel)}</span>`}
function priorityDetail(r){const meta=[];if(r&&r.priority_group&&/^d[0-6]$/i.test(String(r.priority_group||"")))meta.push("同一天按 reset 时间/数量窗口粗分，同窗口同优先级");if(r&&r.reset_at_missing_injected){const bucket=String(r.discovery_bucket||r.priority_group||"").toUpperCase();meta.push(`发现入轮询${bucket?` ${bucket}`:""}`);if(Number(r.discovery_injected_at||0)>0)meta.push(`入桶 ${formatTs(r.discovery_injected_at)}`);const days=Number(r.discovery_cooldown_days||0);if(days>0)meta.push(`发现冷却 ${days} 天${bucket?` -> ${bucket}`:""}`)}if(r&&r.db_reset_at)meta.push(`重置 ${formatTs(r.db_reset_at)}`);if(r&&r.priority_desired!==null&&r.priority_desired!==undefined&&r.priority_desired!=="")meta.push(`目标 ${r.priority_desired}`);if(r&&r.priority_current!==null&&r.priority_current!==undefined&&r.priority_current!=="")meta.push(`当前 ${r.priority_current}`);return meta.join(" · ")||(r&&r.priority_group?"已纳入分层":"未同步")}
function errorTextForRow(r){if(r&&r.error)return String(r.error);if(isQuotaTrackedRow(r)&&r&&r.db_reset_at)return`额度低层 · 待 ${formatTs(r.db_reset_at)} 后恢复检查`;if(isQuotaTrackedRow(r))return"额度低层 · 等待后续恢复检查";return""}
function emptyDeleteBucket(panelId="",panelName=""){return{panel_id:panelId,panel_name:panelName,last_24h:0,last_7d:0,total:0,review_count:0,rescue_due:0,rescue_retry_later:0,rescue_over_7d:0,rescue_attempts:0,next_rescue_at:0,rescue_by_status:{},review_by_reason:{token_expired:0,invalid_session:0,credential_issue:0,deactivated:0,other_401:0,unknown:0},by_source:{manual_delete:0,auto_401_delete:0,auto_401_close:0,auto_401_mark:0,auto_401_rescue_archive:0,auto_quota_delete:0},last_event:null}}
function reviewReasonLabel(kind){return({token_expired:"凭证过期",invalid_session:"会话失效",credential_issue:"登录失效",deactivated:"账号停用",other_401:"其他401",unknown:"未分类"}[String(kind||"")]||"未分类")}
function emptyPriorityBucket(panelId="",panelName=""){return{panel_id:panelId,panel_name:panelName,d0:0,d1:0,d2:0,d3:0,d4:0,d5:0,d6:0,reset_at_missing:0,reset_at_missing_injected:0,discovery_cooldown:0,quota_exhausted:0,invalid_401:0,tracked:0}}
function emptyDbBucket(panelId="",panelName=""){return{panel_id:panelId,panel_name:panelName,db_path:"",total:0,present_remote:0,missing_remote:0,enabled:0,standby:0,invalid_401:0,quota_exhausted:0,usage_missing:0,panels:0}}
function emptyQuotaBucket(panelId="",panelName=""){return{panel_id:panelId,panel_name:panelName,invalid_quota:0,pending_recovery:0,reset_known:0,due_now:0,standby_quota:0,next_reset_at:0,next_recovery_at:0,auto_recover_enabled:false}}
function formatTs(ts){const n=Number(ts||0);if(!n)return"暂无";const d=new Date(n*1000);if(Number.isNaN(d.getTime()))return"暂无";const p=v=>String(v).padStart(2,"0");return`${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`}
function deleteSourceLabel(src){return({manual_delete:"手动删除",auto_401_delete:"自动401删除",auto_401_close:"自动401停用",auto_401_mark:"自动401标记",auto_401_rescue_archive:"401救援归档",auto_quota_delete:"自动额度删除"}[String(src||"")]||String(src||"未知来源"))}
function activeDeleteBucket(){const panel=currentPanel();if(!panel)return(DELETE_STATS&&DELETE_STATS.global)||emptyDeleteBucket();const panels=(DELETE_STATS&&DELETE_STATS.panels)||{};return panels[panel.id]||emptyDeleteBucket(panel.id,panel.name)}
function activePriorityBucket(){const panel=currentPanel();if(!panel)return(PRIORITY_STATS&&PRIORITY_STATS.global)||emptyPriorityBucket();const panels=(PRIORITY_STATS&&PRIORITY_STATS.panels)||{};return panels[panel.id]||emptyPriorityBucket(panel.id,panel.name)}
function activeDbBucket(){const panel=currentPanel();if(!panel)return(DB_STATE&&DB_STATE.global)||emptyDbBucket();const panels=(DB_STATE&&DB_STATE.panels)||{};return panels[panel.id]||emptyDbBucket(panel.id,panel.name)}
function activeQuotaBucket(){const panel=currentPanel();if(!panel)return(QUOTA_STATS&&QUOTA_STATS.global)||emptyQuotaBucket();const panels=(QUOTA_STATS&&QUOTA_STATS.panels)||{};return panels[panel.id]||emptyQuotaBucket(panel.id,panel.name)}
function export401FilenameFromHeader(resp,fallback){const cd=resp.headers.get("Content-Disposition")||"";const m=cd.match(/filename="?([^";]+)"?/i);return m&&m[1]?m[1]:fallback}
async function export401Review(reasonKind){const globalBucket=(DELETE_STATS&&DELETE_STATS.global)||emptyDeleteBucket();const byReason=globalBucket.review_by_reason||{};const count=Number(byReason[reasonKind]||0);const reasonLabel=reviewReasonLabel(reasonKind);if(count<=0){document.getElementById("actionLine").textContent=`当前全局没有可导出的${reasonLabel}名单`;return}try{document.getElementById("actionLine").textContent=`正在导出全部${reasonLabel}名单...`;const params=new URLSearchParams();params.set("reason_kind",reasonKind);const resp=await fetch(`/api/review-401-export?${params.toString()}`,{credentials:"same-origin"});if(resp.status===401){showLogin("未登录或会话已过期，请重新登录。");return}if(!resp.ok){let text="";try{text=await resp.text()}catch(_){}throw new Error(text||`HTTP ${resp.status}`)}const blob=await resp.blob();const href=URL.createObjectURL(blob);const a=document.createElement("a");a.href=href;a.download=export401FilenameFromHeader(resp,`${reasonKind}-review-401.json`);document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(href),1000);document.getElementById("actionLine").textContent=`已导出全部${reasonLabel}名单，共 ${count} 条`}catch(e){document.getElementById("actionLine").textContent=`导出失败: ${e.message}`}}
function renderDeleteStats(force=false){const grid=document.getElementById("deleteStatsGrid");const line=document.getElementById("deleteStatsLine");const recentEl=document.getElementById("deleteStatsRecent");if(!grid||!line||!recentEl)return;const panel=currentPanel();const bucket=activeDeleteBucket();const globalBucket=(DELETE_STATS&&DELETE_STATS.global)||emptyDeleteBucket();const bySource=bucket.by_source||{};const byReason=bucket.review_by_reason||{};const globalByReason=globalBucket.review_by_reason||{};const last=bucket.last_event||null;const reviewCount=Number(bucket.review_count||0);const unknownCount=Number(byReason.unknown||0)+Number(byReason.other_401||0)+Number(byReason.credential_issue||0);const scope=panel?`当前面板 ${panel.name}`:"全部面板";const key=JSON.stringify({scope:panel?panel.id:"all",bucket,recent:(DELETE_STATS&&DELETE_STATS.recent_events)||[],review:(DELETE_STATS&&DELETE_STATS.recent_review_entries)||[]});if(!force&&key===DELETE_STATS_RENDER_KEY)return;DELETE_STATS_RENDER_KEY=key;const cards=[{label:"24小时新增",value:Number(bucket.last_24h||0),sub:"新增账号"},{label:"7天新增",value:Number(bucket.last_7d||0),sub:scope},{label:"凭证过期",value:Number(byReason.token_expired||0),sub:`全局 ${Number(globalByReason.token_expired||0)}`},{label:"会话失效",value:Number(byReason.invalid_session||0),sub:`全局 ${Number(globalByReason.invalid_session||0)}`},{label:"工作区停用",value:Number(byReason.deactivated||0),sub:`全局 ${Number(globalByReason.deactivated||0)}`},{label:"救援到期",value:Number(bucket.rescue_due||0),sub:`重试 ${Number(bucket.rescue_retry_later||0)} · 超7天 ${Number(bucket.rescue_over_7d||0)}`},{label:"最近处理",value:last?`${Number(last.count||0)} 个`:"暂无",sub:last?`${last.panel_name||scope} · ${deleteSourceLabel(last.source)} · ${formatTs(last.ts)}`:"暂无"}];grid.innerHTML=cards.map(card=>`<div class="delete-card"><div class="k">${esc(card.label)}</div><div class="v">${esc(String(card.value))}</div><div class="s">${esc(card.sub)}</div></div>`).join("");const started=formatTs(DELETE_STATS&&DELETE_STATS.tracking_started_at);line.textContent=`${scope} · 当前核查名单 ${reviewCount} 条；自动删除 ${Number(bySource.auto_401_delete||0)} 条，自动标记 ${Number(bySource.auto_401_mark||0)} 条，救援归档 ${Number(bySource.auto_401_rescue_archive||0)} 条。统计开始于 ${started}。`;const review=Array.isArray(DELETE_STATS&&DELETE_STATS.recent_review_entries)?DELETE_STATS.recent_review_entries:[];recentEl.textContent=review.length?`最近加入核查名单: ${review.slice(0,3).map(item=>`${formatTs(item.last_seen_at)} ${item.panel_name||item.panel_id||"-"} ${reviewReasonLabel(item.reason_kind)} ${item.account||item.name}`).join(" | ")}`:"暂无401核查名单记录。"}
function renderPriorityStats(force=false){const grid=document.getElementById("priorityStatsGrid");const line=document.getElementById("priorityStatsLine");if(!grid||!line)return;const panel=currentPanel();const bucket=activePriorityBucket();const dbBucket=activeDbBucket();const scope=panel?`当前面板 ${panel.name}`:"全部面板";const schedule=panel?scheduleForPanel(panel.id):null;const nextFrontier=schedule&&Number(schedule.next_frontier_run_at||0)>0?formatTs(schedule.next_frontier_run_at):"暂无";const key=JSON.stringify({scope:panel?panel.id:"all",bucket,dbBucket,updated_at:(PRIORITY_STATS&&PRIORITY_STATS.updated_at)||0});if(!force&&key===PRIORITY_STATS_RENDER_KEY)return;PRIORITY_STATS_RENDER_KEY=key;const cards=[{label:"已纳入分层",value:Number(bucket.tracked||0),sub:`在线 ${Number(dbBucket.present_remote||0)}`},{label:"D0",value:Number(bucket.d0||0),sub:"最高层"},{label:"D1",value:Number(bucket.d1||0),sub:"次高层"},{label:"D2",value:Number(bucket.d2||0),sub:"近两天重置"},{label:"D3",value:Number(bucket.d3||0),sub:"中段层"},{label:"D4",value:Number(bucket.d4||0),sub:"中后段"},{label:"D5",value:Number(bucket.d5||0),sub:"后段层"},{label:"D6",value:Number(bucket.d6||0),sub:"最后使用"},{label:"额度低层",value:Number(bucket.quota_exhausted||0),sub:"降级等待恢复"},{label:"401低优先级",value:Number(bucket.invalid_401||0),sub:"保留启用/CPA接管"},{label:"待发现",value:Number(bucket.reset_at_missing||0),sub:"还没排入轮询"},{label:"发现入轮询",value:Number(bucket.reset_at_missing_injected||0),sub:"已参与D桶"},{label:"发现冷却",value:Number(bucket.discovery_cooldown||0),sub:"无reset逐日后移"}];grid.innerHTML=cards.map(card=>`<div class="delete-card"><div class="k">${esc(card.label)}</div><div class="v">${esc(String(card.value))}</div><div class="s">${esc(card.sub)}</div></div>`).join("");if(Number(bucket.tracked||0)<=0){line.textContent=`${scope} · 还没有拿到优先级分层数据，先执行一次“同步状态库”或“刷新账号列表”。`;return}line.textContent=panel?`${scope} · 最近同步 ${formatTs((PRIORITY_STATS&&PRIORITY_STATS.updated_at)||0)} · 下次有问题凭证处理 ${nextFrontier}。优先级分桶每日低风险同步；规则：D桶优先，缺reset先进入待发现；健康待发现可入D桶，若仍无reset会按日后移降温，额度低层豁免；每日低风险同步只写priority。`:`${scope} · 最近同步 ${formatTs((PRIORITY_STATS&&PRIORITY_STATS.updated_at)||0)}。规则：D桶优先，缺reset先进入待发现；健康待发现可入D桶，若仍无reset会按日后移降温，额度低层豁免；每日低风险同步只写priority。`}
function renderQuotaStats(force=false){const grid=document.getElementById("quotaStatsGrid");const line=document.getElementById("quotaStatsLine");if(!grid||!line)return;const panel=currentPanel();const bucket=activeQuotaBucket();const dbBucket=activeDbBucket();const scope=panel?`当前面板 ${panel.name}`:"全部面板";const key=JSON.stringify({scope:panel?panel.id:"all",bucket,dbBucket,enabled:QUOTA_CHECKS_ENABLED});if(!force&&key===QUOTA_STATS_RENDER_KEY)return;QUOTA_STATS_RENDER_KEY=key;if(!QUOTA_CHECKS_ENABLED){grid.innerHTML=`<div class="delete-card"><div class="k">额度功能状态</div><div class="v">已暂停</div><div class="s">${esc(scope)}</div></div>`;line.textContent=`${scope} · ${QUOTA_DISABLED_MESSAGE}`;return}const cards=[{label:"额度低层",value:Number(bucket.invalid_quota||0),sub:"当前总数"},{label:"已记录 reset",value:Number(bucket.reset_known||0),sub:`usage空白 ${Number(dbBucket.usage_missing||0)}`},{label:"到点待复查",value:Number(bucket.due_now||0),sub:bucket.auto_recover_enabled?"自动重检":"仅手动触发"},{label:"下次恢复检查",value:(bucket.next_recovery_at?formatTs(bucket.next_recovery_at):"暂无"),sub:`最近 reset ${bucket.next_reset_at?formatTs(bucket.next_reset_at):"暂无"}`},{label:"备用池低层",value:Number(bucket.standby_quota||0),sub:scope},{label:"401低优先级",value:Number(dbBucket.invalid_401||0),sub:"独立统计"}];grid.innerHTML=cards.map(card=>`<div class="delete-card"><div class="k">${esc(card.label)}</div><div class="v">${esc(String(card.value))}</div><div class="s">${esc(card.sub)}</div></div>`).join("");line.textContent=`${scope} · 额度低层账号保持启用，但不会进入前沿窗口；恢复检查只复查 reset 已到的账号。`}
function renderTaskStack(force=false){return}
function head(auto=AUTO_STATE,force=false){const panel=currentPanel();const panelRows=currentPanelRows();const dbBucket=activeDbBucket();const quotaBucket=activeQuotaBucket();const priorityBucket=activePriorityBucket();const healthy=healthyActiveRows(panelRows).length;const closed=panelRows.filter(r=>String(r.status_key||"")==="closed").length;const standby=panelRows.filter(r=>String(r.status_key||"")==="standby").length;const invalid401=Number(dbBucket.invalid_401||priorityBucket.invalid_401||0);const quotaLow=Number(quotaBucket.invalid_quota||priorityBucket.quota_exhausted||dbBucket.quota_exhausted||0);const summary=document.getElementById("summaryLine");if(summary)summary.textContent=panel?`当前工作区 ${panel.name} · 可用 ${healthy} · 普通停用 ${closed} · 备用 ${standby} · 401 ${invalid401} · 额度低层 ${quotaLow}`:`全部面板视图 · 可用 ${healthyActiveRows(ROWS).length} · 401 ${Number(((DB_STATE&&DB_STATE.global)||{}).invalid_401||0)} · 额度低层 ${Number((((QUOTA_STATS&&QUOTA_STATS.global)||{}).invalid_quota)||0)} · 面板 ${SUM.panels||0}`;const autoLine=document.getElementById("autoLine");if(autoLine)autoLine.textContent=`自动调度状态: ${(auto&&auto.status)||"未启动"} (${auto&&auto.running?"运行中":"停止"})`;renderHero(auto);renderStatusStrip(auto,force);renderInsightsCharts(force);renderDeleteStats(force);renderPriorityStats(force);renderQuotaStats(force);renderContextRibbon();syncSectionNavActive()}
function sync(s){if(!s)return;wcfg(s.config||{});ROWS=Array.isArray(s.rows)?s.rows:[];SUM=s.summary||SUM;AUTO_STATE=s.auto||{};AUTO_SCHEDULE=s.auto_schedule||AUTO_SCHEDULE;DELETE_STATS=s.deletion_stats||DELETE_STATS;PRIORITY_STATS=s.priority_stats||PRIORITY_STATS;DB_STATE=s.credential_db||DB_STATE;QUOTA_STATS=s.quota_stats||QUOTA_STATS;EMAIL_STATS=s.email_stats||EMAIL_STATS;const ns=new Set(ROWS.map(x=>x.row_key));for(const n of Array.from(SEL)){if(!ns.has(n))SEL.delete(n)}head(AUTO_STATE,true);draw()}
async function j(url,opt){const r=await fetch(url,opt);let d={};try{d=await r.json()}catch(_){d={}}if(r.status===401){const e=new Error("未登录或会话已过期，请重新登录。");e.code=401;throw e}if(!r.ok||d&&d.ok===false)throw new Error((d&&d.error)||`HTTP ${r.status}`);return d}
function chartColor(key){return({active:"#3fc58b",standby:"#8d7cf6",closed:"#9badba",invalid_401:"#ff6b8f",invalid_quota:"#f2a84b",unknown:"#5aa7e8",ok:"#3fc58b",disabled:"#9badba",error:"#ff6b8f"}[String(key||"")]||"#7aa6c2")}
function donutGradient(parts){const total=parts.reduce((sum,item)=>sum+Math.max(0,Number(item.value||0)),0);if(total<=0)return"rgba(120,150,170,.22) 0deg 360deg";let cur=0;return parts.map(item=>{const value=Math.max(0,Number(item.value||0));const start=cur;cur+=value/total*360;return`${item.color} ${start.toFixed(2)}deg ${Math.max(cur,start+.8).toFixed(2)}deg`}).join(",")}
function renderLegend(parts){return`<div class="chart-legend">${parts.map(item=>`<div class="legend-item"><span class="legend-dot" style="background:${esc(item.color)}"></span><span class="legend-label">${esc(item.label)}</span><span class="legend-value">${esc(String(item.value))}</span></div>`).join("")}</div>`}
function renderBarList(items){const max=Math.max(1,...items.map(item=>Number(item.value||0)));return`<div class="bar-list">${items.map(item=>`<div class="bar-row"><div class="bar-label">${esc(item.label)}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.max(2,Math.round(Number(item.value||0)*100/max))}%;background:${esc(item.color||"linear-gradient(90deg,#55a9e8,#2e6f9f)")}"></div></div><div class="bar-value">${esc(String(item.value))}</div></div>`).join("")}</div>`}
function renderMiniBars(items){const max=Math.max(1,...items.map(item=>Number(item.value||0)));return`<div class="mini-bars">${items.map(item=>`<div class="mini-bar"><div class="mini-bar-value">${esc(String(item.value))}</div><div class="mini-bar-stick" style="height:${Math.max(8,Math.round(Number(item.value||0)*96/max))}px;background:${esc(item.color||"linear-gradient(180deg,#ff8ab5,#4f8fbe)")}"></div><div class="mini-bar-label">${esc(item.label)}</div></div>`).join("")}</div>`}
function renderKpiPills(items){return`<div class="ops-kpi-grid">${items.map(item=>`<div class="ops-kpi"><div class="k">${esc(item.label)}</div><div class="v">${esc(String(item.value))}</div><div class="s">${esc(item.sub||"")}</div></div>`).join("")}</div>`}
function emailFromText(text){let s=String(text||"").trim();if(!s)return"";s=s.replace(/^codex[_-]/i,"").replace(/\\.json$/i,"");const m=s.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}/i);if(!m)return"";return m[0].replace(/[.,;:)"'\\]>]+$/g,"").toLowerCase()}
function rowEmail(r){if(!r)return"";for(const v of [r.account,r.email,r.name]){const e=emailFromText(v);if(e)return e}return""}
function emailDomain(email){const e=String(email||"").trim().toLowerCase();const at=e.lastIndexOf("@");if(at<0)return"未知";const d=e.slice(at+1).replace(/^\\.+|\\.+$/g,"");return d||"未知"}
function buildEmailStats(rows){const domainMap=new Map();const invalid=[];let resetUnknown=0;let discoveryInjected=0;for(const r of rows||[]){const email=rowEmail(r);const domain=emailDomain(email);if(!domainMap.has(domain))domainMap.set(domain,{domain,total:0,active:0,standby:0,closed:0,invalid_401:0,invalid_quota:0,unknown:0,reset_unknown:0,discovery_injected:0,samples:[]});const item=domainMap.get(domain);item.total++;const key=String(r&&r.status_key||"unknown");if(item[key]!==undefined)item[key]++;else item.unknown++;const isInjected=!!(r&&r.reset_at_missing_injected);const isResetUnknown=String(r&&r.priority_raw_group||r&&r.priority_group||"")==="reset_at_missing"&&!isInjected;if(isResetUnknown){item.reset_unknown++;resetUnknown++}if(isInjected){item.discovery_injected++;discoveryInjected++}if(email&&item.samples.length<3&&!item.samples.includes(email))item.samples.push(email);if(key==="invalid_401"||r&&r.invalid_401_label){invalid.push({email:email||String(r.account||r.name||"-"),domain,panel_name:String(r.panel_name||""),name:String(r.name||""),reason:String(r.invalid_401_label||r.disabled_reason_label||"401"),message:String(r.error||"")})}}const domains=Array.from(domainMap.values()).sort((a,b)=>Number(b.total||0)-Number(a.total||0)||String(a.domain).localeCompare(String(b.domain)));invalid.sort((a,b)=>String(a.domain).localeCompare(String(b.domain))||String(a.email).localeCompare(String(b.email)));return{domains,invalid,total:(rows||[]).length,domain_count:domains.length,invalid_count:invalid.length,reset_unknown:resetUnknown,discovery_injected:discoveryInjected,updated_at:0,next_refresh_at:0}}
function activeEmailStats(panel,rows){const source=EMAIL_STATS||{};const bucket=panel?((source.panels||{})[panel.id]||null):(source.global||null);if(bucket&&Array.isArray(bucket.domains)){return{...bucket,updated_at:source.updated_at||bucket.updated_at||0,next_refresh_at:source.next_refresh_at||bucket.next_refresh_at||0,refresh_interval_seconds:source.refresh_interval_seconds||43200}}return buildEmailStats(rows)}
function renderEmailDomainList(domains){const top=(domains||[]);if(!top.length)return'<div class="chart-empty">暂无邮箱后缀数据<br>刷新账号列表或同步状态库后展示</div>';const max=Math.max(1,...top.map(item=>Number(item.total||0)));return`<div class="email-domain-list">${top.map(item=>`<div class="email-domain-row" title="${esc((item.samples||[]).join(' / '))}"><div class="email-domain-name">${esc(item.domain)}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.max(2,Math.round(Number(item.total||0)*100/max))}%;background:linear-gradient(90deg,#7cc8f2,#456fb1)"></div></div><div class="email-domain-meta">${esc(String(item.total||0))}${Number(item.reset_unknown||0)>0?` · 待发现 ${esc(String(item.reset_unknown))}`:""}${Number(item.discovery_injected||0)>0?` · 入轮询 ${esc(String(item.discovery_injected))}`:""}${Number(item.invalid_401||0)>0?` · <b>401 ${esc(String(item.invalid_401))}</b>`:""}</div></div>`).join("")}</div>`}
function renderEmail401List(items){const list=(items||[]);if(!list.length)return'<div class="chart-empty">当前视角没有 401 邮箱<br>不会触发任何重新检测</div>';return`<div class="email-401-list">${list.map(item=>`<div class="email-401-item"><div class="email-401-main"><div class="email-401-email" title="${esc(item.email)}">${esc(item.email)}</div><div class="email-401-tag">${esc(item.domain)}</div></div><div class="email-401-sub">${esc(item.panel_name||"-")} · ${esc(item.name||"-")} · ${esc(item.reason||"401")}${item.message?` · ${esc(item.message).slice(0,120)}`:""}</div></div>`).join("")}</div>`}
function renderInsightsCharts(force=false){
const healthEl=document.getElementById("healthChartCard");
const priorityEl=document.getElementById("priorityChartCard");
const issueEl=document.getElementById("issueChartCard");
const opsEl=document.getElementById("opsChartCard");
const emailDomainEl=document.getElementById("emailDomainChartCard");
const email401El=document.getElementById("email401ChartCard");
const scopeEl=document.getElementById("insightsScope");
if(!healthEl||!priorityEl||!issueEl||!opsEl||!emailDomainEl||!email401El)return;
const panel=currentPanel();
const rows=currentPanelRows();
const dbBucket=activeDbBucket();
const quotaBucket=activeQuotaBucket();
const priorityBucket=activePriorityBucket();
const deleteBucket=activeDeleteBucket();
const emailStats=activeEmailStats(panel,rows);
const scope=panel?`当前工作区 ${panel.name}`:"全部面板";
const counts={active:healthyActiveRows(rows).length,standby:rows.filter(r=>String(r.status_key||"")==="standby").length,closed:rows.filter(r=>String(r.status_key||"")==="closed"&&!isQuotaTrackedRow(r)).length,invalid_401:Number(dbBucket.invalid_401||0),invalid_quota:Number(quotaBucket.invalid_quota||priorityBucket.quota_exhausted||0),unknown:rows.filter(r=>String(r.status_key||"")==="unknown").length};
const total=rows.length||Object.values(counts).reduce((a,b)=>a+Number(b||0),0);
const riskTotal=Number(counts.invalid_401||0)+Number(counts.invalid_quota||0)+Number(counts.unknown||0);
const healthyRate=total?Math.round(Number(counts.active||0)*100/total):0;
const nextTask=allScheduledTasks()[0]||null;
const renderKey=JSON.stringify({scope:panel?panel.id:"all",counts,priorityBucket,deleteBucket,nextTask,emailUpdated:emailStats.updated_at||0,emailDomains:(emailStats.domains||[]).map(x=>[x.domain,x.total,x.invalid_401,x.reset_unknown,x.discovery_injected]),email401:(emailStats.invalid||[]).map(x=>[x.email,x.name]),updated:(PRIORITY_STATS&&PRIORITY_STATS.updated_at)||0});
if(!force&&INSIGHTS_RENDER_KEY===renderKey)return;
INSIGHTS_RENDER_KEY=renderKey;
if(scopeEl)scopeEl.textContent=`${scope} · 展示看板模式：健康、分层、邮箱后缀与 401 邮箱统一概览，低频操作默认折叠。`;
const healthParts=[{key:"active",label:"健康",value:counts.active,color:chartColor("active")},{key:"standby",label:"备用",value:counts.standby,color:chartColor("standby")},{key:"closed",label:"停用",value:counts.closed,color:chartColor("closed")},{key:"invalid_401",label:"401",value:counts.invalid_401,color:chartColor("invalid_401")},{key:"invalid_quota",label:"低层",value:counts.invalid_quota,color:chartColor("invalid_quota")},{key:"unknown",label:"未知",value:counts.unknown,color:chartColor("unknown")}];
healthEl.innerHTML=`<div class="chart-head"><div><div class="chart-title">账号健康占比</div><div class="chart-sub">${esc(scope)} · 共 ${total} 个账号</div></div><div class="chart-meta">健康率 ${healthyRate}%</div></div><div class="donut-wrap"><div class="donut-viz" style="--donut:${donutGradient(healthParts)}"><div class="donut-center"><div class="big">${esc(String(counts.active))}</div><div class="small">健康</div></div></div>${renderLegend(healthParts)}</div>`;
const priorityItems=[...(["d0","d1","d2","d3","d4","d5","d6"].map((key,idx)=>({label:key.toUpperCase(),value:Number(priorityBucket[key]||0),color:`linear-gradient(90deg,hsl(${205+idx*9} 78% 62%),hsl(${205+idx*9} 70% 42%))`}))),{label:"待发现",value:Number(priorityBucket.reset_at_missing||0),color:"linear-gradient(90deg,#9db4ff,#6374d8)"},{label:"低层",value:Number(priorityBucket.quota_exhausted||0),color:"linear-gradient(90deg,#f2c36b,#dc8c27)"}];
priorityEl.innerHTML=`<div class="chart-head"><div><div class="chart-title">账号分层</div><div class="chart-sub">已纳入 ${Number(priorityBucket.tracked||0)} · 待发现 ${Number(priorityBucket.reset_at_missing||0)} · 发现入轮询 ${Number(priorityBucket.reset_at_missing_injected||0)} · 冷却 ${Number(priorityBucket.discovery_cooldown||0)}</div></div><div class="chart-meta">D 桶排序</div></div>${Number(priorityBucket.tracked||0)>0?renderBarList(priorityItems):'<div class="chart-empty">暂无分层数据<br>先刷新账号列表或同步状态库</div>'}`;
const reasons=(deleteBucket.review_by_reason)||{};
const issueItems=[{label:"凭证",value:Number(reasons.token_expired||0),color:"linear-gradient(180deg,#ff8ab5,#d94d75)"},{label:"会话",value:Number(reasons.invalid_session||0),color:"linear-gradient(180deg,#f5b46c,#cb7a25)"},{label:"停用",value:Number(reasons.deactivated||0),color:"linear-gradient(180deg,#9ab3c6,#607a8e)"},{label:"其他",value:Number(reasons.other_401||0)+Number(reasons.credential_issue||0),color:"linear-gradient(180deg,#8da2ff,#5262bd)"},{label:"未知",value:Number(reasons.unknown||0),color:"linear-gradient(180deg,#70c8f6,#2e78a8)"}];
issueEl.innerHTML=`<div class="chart-head"><div><div class="chart-title">401 核查构成</div><div class="chart-sub">24h新增 ${Number(deleteBucket.last_24h||0)} · 7天 ${Number(deleteBucket.last_7d||0)} · 今日救援 ${Number(deleteBucket.rescue_due||0)}</div></div><div class="chart-meta">核查 ${Number(deleteBucket.review_count||0)}</div></div>${renderMiniBars(issueItems)}`;
const opsKpis=[{label:"健康率",value:`${healthyRate}%`,sub:`健康 ${counts.active} / 总数 ${total}`},{label:"待发现",value:Number(priorityBucket.reset_at_missing||0),sub:"尚未排入轮询"},{label:"发现入轮询",value:Number(priorityBucket.reset_at_missing_injected||0),sub:`冷却 ${Number(priorityBucket.discovery_cooldown||0)}`},{label:"风险账号",value:riskTotal,sub:`401 ${counts.invalid_401} · 低层 ${counts.invalid_quota}`},{label:"备用池",value:counts.standby,sub:`停用 ${counts.closed} · 未知 ${counts.unknown}`}];
const opsBars=[{label:"健康",value:counts.active,color:"linear-gradient(90deg,#3fc58b,#1f9c6b)"},{label:"待发现",value:Number(priorityBucket.reset_at_missing||0),color:"linear-gradient(90deg,#9db4ff,#6374d8)"},{label:"备用",value:counts.standby,color:"linear-gradient(90deg,#8d7cf6,#5965d8)"},{label:"401",value:counts.invalid_401,color:"linear-gradient(90deg,#ff8ab5,#d94d75)"},{label:"低层",value:counts.invalid_quota,color:"linear-gradient(90deg,#f2c36b,#dc8c27)"}];
const nextText=nextTask?`${nextTask.panel_name} · ${nextRunKindLabel(nextTask.kind)} · ${formatTs(nextTask.at)} · ${formatRemaining(nextTask.at)}`:"自动调度暂无待执行任务";
opsEl.innerHTML=`<div class="chart-head"><div><div class="chart-title">运营态势</div><div class="chart-sub">纯展示视图 · 操作区未展开时不显示勾选列</div></div><div class="chart-meta">看板模式</div></div>${renderKpiPills(opsKpis)}<div class="ops-meter" style="--ok:${healthyRate}%"></div><div style="margin-top:12px">${renderBarList(opsBars)}</div><div class="ops-next">下一条任务：${esc(nextText)}</div>`;
emailDomainEl.innerHTML=`<div class="chart-head"><div><div class="chart-title">邮箱后缀分布</div><div class="chart-sub">${esc(scope)} · 当前池子 ${emailStats.total} 个账号 · 待发现 ${Number(emailStats.reset_unknown||0)} · 入轮询 ${Number(emailStats.discovery_injected||0)}</div></div><div class="chart-meta">${emailStats.domain_count} 个后缀 · ${emailStats.updated_at?formatTs(emailStats.updated_at):"实时"}</div></div>${renderEmailDomainList(emailStats.domains)}`;
email401El.innerHTML=`<div class="chart-head"><div><div class="chart-title">401 邮箱列表</div><div class="chart-sub">仅展示当前状态/核查链中已标记 401 的凭证邮箱，不重新探测</div></div><div class="chart-meta">${emailStats.invalid_count} 条</div></div>${renderEmail401List(emailStats.invalid)}`;
}
function renderActionsVisibility(){const section=document.getElementById("actionsSection");const btn=document.getElementById("btnToggleActions");if(section)section.classList.toggle("collapsed",!!ACTIONS_COLLAPSED);document.body.classList.toggle("display-mode",!!ACTIONS_COLLAPSED);document.body.classList.toggle("actions-open",!ACTIONS_COLLAPSED);if(ACTIONS_COLLAPSED&&SEL.size){SEL.clear();draw()}if(btn)btn.textContent=ACTIONS_COLLAPSED?"展开操作":"收起操作";renderSectionNav();syncSectionNavActive()}
function renderDetailsVisibility(){const btn=document.getElementById("btnToggleDetails");document.body.classList.toggle("details-collapsed",!!DETAILS_COLLAPSED);if(btn)btn.textContent=DETAILS_COLLAPSED?"展开详细数据":"收起详细数据";if(!DETAILS_COLLAPSED)draw();renderSectionNav();syncSectionNavActive()}
function renderHero(auto=AUTO_STATE){const grid=document.getElementById("heroGrid");if(!grid)return;const panel=currentPanel();const rows=currentPanelRows();const filtered=frows();const dbBucket=activeDbBucket();const quotaBucket=activeQuotaBucket();const priorityBucket=activePriorityBucket();const healthy=healthyActiveRows(rows).length;const scope=panel?panel.name:"全部面板";const standby=rows.filter(r=>r.status_key==="standby").length;const totalInScope=panel?rows.length:(SUM.total||ROWS.length);const cards=[{label:"当前工作区",value:scope,sub:`${panel?"手动操作只作用这个面板":"当前为全局视角"}`},{label:"健康可用账号",value:String(healthy),sub:`在线 ${Number(dbBucket.present_remote||rows.length)} · 备用 ${Number(dbBucket.standby||standby)}`},{label:"当前筛选",value:`${filtered.length} / ${totalInScope}`,sub:ACTIONS_COLLAPSED?"当前筛选结果，仅作为展示视图":(SEL.size?`已勾选 ${SEL.size} 个账号`:"操作区已展开，可勾选处理")},{label:"异常概况",value:`401 ${Number(dbBucket.invalid_401||priorityBucket.invalid_401||0)}`,sub:`额度低层 ${Number(quotaBucket.invalid_quota||0)} · 待恢复 ${Number(quotaBucket.due_now||0)}`}];grid.innerHTML=cards.map(card=>`<div class="hero-card"><div class="hero-label">${esc(card.label)}</div><div class="hero-value">${esc(card.value)}</div><div class="hero-sub">${esc(card.sub)}</div></div>`).join("")}
function renderStatusStrip(auto=AUTO_STATE,force=false){const wrap=document.getElementById("statusStrip");if(!wrap)return;const tasks=allScheduledTasks();const nextTask=tasks[0]||null;const rg=(auto&&auto.risk_guard)||{};let riskTone="ok",riskValue="正常",riskSub=rg.enabled?`风控保护已启用${rg.canary_enabled?` · Canary ${Number(rg.canary_size||0)}个`:""}`:"风控保护未启用";if(rg.circuit_open){riskTone="error";riskValue="已熔断";riskSub=`${rg.next_until?formatTs(rg.next_until):"等待恢复"}${rg.reason?` · ${rg.reason}`:""}`}else if(rg.degraded){riskTone="warn";riskValue="降速中";riskSub=`${rg.next_until?formatTs(rg.next_until):"观察中"}${rg.reason?` · ${rg.reason}`:""}`}else if(!rg.enabled){riskTone="off";riskValue="未启用"}const cards=[{tone:(auto&&auto.running)?"ok":"off",label:"调度器",value:(auto&&auto.running)?"运行中":"已停止",sub:(auto&&auto.status)||"未启动"},{tone:nextTask?"warn":"off",label:"下一条任务",value:nextTask?`${nextTask.panel_name} · ${nextRunKindLabel(nextTask.kind)}`:"暂无待执行任务",sub:nextTask?`${formatTs(nextTask.at)} · ${formatRemaining(nextTask.at)}`:"请先启动自动调度"},{tone:riskTone,label:"Risk Guard",value:riskValue,sub:riskSub}];const key=JSON.stringify({running:auto&&auto.running,status:auto&&auto.status,next:nextTask,rg});if(!force&&STATUS_STRIP_RENDER_KEY===key)return;STATUS_STRIP_RENDER_KEY=key;wrap.innerHTML=cards.map(card=>`<div class="status-card ${esc(card.tone)}"><div class="k">${esc(card.label)}</div><div class="v">${esc(card.value)}</div><div class="s">${esc(card.sub)}</div></div>`).join("")}
function draw(){
const tb=document.getElementById("rowsBody");
const panel=currentPanel();
const panelRows=currentPanelRows();
if(DETAILS_COLLAPSED){
 if(tb)tb.innerHTML="";
 const totalInScope=panel?panelRows.length:(SUM.total||ROWS.length);
 document.getElementById("footLeft").textContent=panel?`当前面板 ${panel.name}，详细数据已折叠（共 ${totalInScope} 个账号）`:`详细数据已折叠（共 ${totalInScope} 个账号）`;
 syncSectionNavActive();
 return;
}
const rows=frows();
if(!rows.length){tb.innerHTML=`<tr><td colspan="${ACTIONS_COLLAPSED?5:6}">无数据</td></tr>`}else{tb.innerHTML=rows.map(r=>{const pDetail=priorityDetail(r);const err=errorTextForRow(r);const quotaTracked=isQuotaTrackedRow(r);const statusNote=quotaTracked?"已降到额度低层，等待后续恢复检查":(String(r.status_key||"")==="invalid_401"?"保留在 401 核查链中":"");return`<tr class="${(!ACTIONS_COLLAPSED&&SEL.has(r.row_key))?"sel":""}" data-key="${esc(r.row_key)}"><td class="select-cell"><input type="checkbox" data-key="${esc(r.row_key)}" ${SEL.has(r.row_key)?"checked":""}></td><td title="${esc(r.account||r.name||"-")}" class="wrap"><div class="cell-main">${esc(r.name||r.account||"-")}</div><div class="cell-sub">${esc(r.account&&r.account!==r.name?r.account:"")}</div></td><td class="wrap"><div class="status-cell">${statusBadge(r)}${statusNote?`<div class="status-note">${esc(statusNote)}</div>`:""}</div></td><td class="wrap" title="${esc(pDetail)}"><div class="cell-main">${esc(r.priority_label||"-")}</div><div class="cell-sub">${esc(pDetail)}</div></td><td class="wrap" title="${esc(r.usage||"")}"><div class="cell-main">${esc(r.usage||"暂无额度详情")}</div></td><td class="wrap" title="${esc(err)}"><div class="cell-main">${esc(err||"状态正常")}</div><div class="cell-sub">${esc(r.disabled_reason_label||"")}</div></td></tr>`}).join("")}
const totalInScope=panel?panelRows.length:(SUM.total||0);
document.getElementById("footLeft").textContent=panel?`当前面板 ${panel.name}，显示 ${rows.length} / ${totalInScope} 个账号`:`显示 ${rows.length} / ${SUM.total||0} 个账号`;
syncSectionNavActive()}
function detectRows(){const s=Array.from(SEL);return s.length?s:frows().map(x=>x.row_key)}
function formatETA(s){if(s==null||s<0)return"计算中...";if(s===0)return"即将完成";s=Math.round(s);if(s<60)return s+"秒";if(s<3600){return Math.floor(s/60)+"分"+s%60+"秒"}return Math.floor(s/3600)+"时"+Math.floor((s%3600)/60)+"分"}
function formatElapsed(t){if(!t||t<=0)return"";const s=Math.round(Date.now()/1000-t);if(s<0)return"";if(s<60)return s+"秒";if(s<3600)return Math.floor(s/60)+"分"+s%60+"秒";return Math.floor(s/3600)+"时"+Math.floor((s%3600)/60)+"分"}
const EXTRA_LABELS={"invalid_401":"401无效","invalid_quota":"额度耗尽","reset_found":"拿到reset_at","probe_workers":"慢探测并发","skipped_runtime":"筛选跳过","live_401":"当前401总数","live_quota":"当前额度耗尽总数","live_active":"当前活跃","live_closed":"当前已关闭","handled_401":"已处理401","handled_quota":"已处理额度","refill_enabled":"已补位","next_scan_in":"下次任务(秒)","next_event":"下次任务","panel_name":"当前面板","panel_index":"面板序号","panel_total":"面板总数","recovered":"已恢复","archived":"已归档","retry_later":"稍后重试","missing_remote":"远端缺失"};
const BAD_KEYS=new Set(["invalid_401","invalid_quota","live_401","live_quota"]);
let PROGRESS_TIMER=null;
function stopProgressPoll(){if(PROGRESS_TIMER){clearInterval(PROGRESS_TIMER);PROGRESS_TIMER=null}LAST_PROGRESS_OP=""}
function showProgressBar(){const el=document.getElementById("progressWrap");if(el)el.classList.add("active")}
function hideProgressBar(){const el=document.getElementById("progressWrap");if(el)el.classList.remove("active")}
function updateProgressUI(p){if(!p||!p.op)return;const wrap=document.getElementById("progressWrap");const textEl=document.getElementById("progressText");const barEl=document.getElementById("progressBar");const detailEl=document.getElementById("progressDetail");const statsEl=document.getElementById("progressStats");if(!wrap||!textEl||!barEl||!detailEl||!statsEl)return;const total=Number(p.total||0);const done=Number(p.done||0);const success=Number(p.success||0);const failed=Number(p.failed||0);const pct=total>0?Math.min(100,Math.floor(done*100/total)):0;const label=p.op_label||p.op||"处理中";const phase=p.phase||"";const phaseIdx=Number(p.phase_index||0);const phaseTotal=Number(p.phase_total||0);const eta=p.eta_seconds;const startedAt=p.started_at||0;const msg=p.message||"";const extra=p.extra||{};const panelName=String(extra.panel_name||"").trim();const nextEvent=String(extra.next_event||"").trim();wrap.classList.add("active");barEl.style.width=pct+"%";barEl.textContent=pct>5?(pct+"%"):"";let title=[`<b>${esc(label)}</b>`];if(panelName)title.push(`面板 ${esc(panelName)}`);if(phaseTotal>1&&phase)title.push(`阶段${phaseIdx}/${phaseTotal}: ${esc(phase)}`);title.push(`${done}/${total} (${pct}%)`);textEl.innerHTML=title.join(" — ");let det=[];det.push(`成功: ${success}`);if(failed>0)det.push(`<span style="color:#d73662">失败: ${failed}</span>`);det.push(`预计剩余: <b>${formatETA(eta)}</b>`);if(startedAt>0)det.push(`已用: ${formatElapsed(startedAt)}`);if(nextEvent)det.push(`下一步: ${esc(nextRunKindLabel(nextEvent))}`);if(msg)det.push(esc(msg));if(p.last_name&&p.running)det.push(`最新: ${esc(p.last_name).substring(0,30)}`);detailEl.innerHTML=det.join(" &nbsp;|&nbsp; ");const keys=Object.keys(extra);if(keys.length){let html="";for(const k of keys){const v=extra[k];if(v===null||v===undefined)continue;const lbl=EXTRA_LABELS[k]||k;const bad=BAD_KEYS.has(k)&&Number(v)>0;html+=`<span class="ps-item${bad?" bad":""}">${esc(lbl)}: <b>${esc(String(v))}</b></span>`}statsEl.innerHTML=html}else{statsEl.innerHTML=""}}
async function pollProgressOnce(){try{const d=await j("/api/progress");const p=d.progress||{};const op=String(p.op||"");if(LAST_PROGRESS_OP&&LAST_PROGRESS_OP!=="auto_wait"&&(op==="auto_wait"||!op)){try{const s=await j("/api/state");if(s.state)sync(s.state)}catch(_){}}LAST_PROGRESS_OP=op;if(!p.op)return false;updateProgressUI(p);return!!p.running}catch(e){if(e.code===401){showLogin(e.message);stopProgressPoll()}return false}}
async function startProgressPoll(){stopProgressPoll();showProgressBar();await pollProgressOnce();PROGRESS_TIMER=setInterval(async()=>{const r=await pollProgressOnce();if(!r&&PROGRESS_TIMER){setTimeout(()=>{if(!PROGRESS_TIMER)return;hideProgressBar();stopProgressPoll()},4000)}},600)}
const OPS_WITH_PROGRESS=new Set(["refresh","db_sync","check_401","check_quota","check_all","frontier_quota_check","quota_recheck_due","discovery_quota_probe","rescue_401","close","recover_closed","add_standby","remove_standby","delete","manual_patrol","auto_start"]);
async function run(a,needSel=false,ask=""){try{if(a==="check_quota"&&!QUOTA_CHECKS_ENABLED){document.getElementById("actionLine").textContent=QUOTA_DISABLED_MESSAGE;return}let names=[];if(["check_401","check_quota","check_all"].includes(a)){names=detectRows()}else if(needSel){names=Array.from(SEL);if(!names.length){alert("请先勾选账号");return}}if(ask&&!window.confirm(ask))return;document.getElementById("actionLine").textContent="执行中...";if(OPS_WITH_PROGRESS.has(a))await startProgressPoll();const actionPanelId=(a==="frontier_quota_check")?"":(ACTIVE_PANEL_ID||"");const d=await j("/api/run",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:a,config:rcfg(),selected_rows:names,active_panel_id:actionPanelId})});if(d.state)sync(d.state);if(OPS_WITH_PROGRESS.has(a)){await pollProgressOnce();setTimeout(()=>{stopProgressPoll();hideProgressBar()},4000)}document.getElementById("actionLine").textContent=d.message||"执行完成"}catch(e){stopProgressPoll();hideProgressBar();if(e.code===401){showLogin(e.message);return}document.getElementById("actionLine").textContent=`失败: ${e.message}`}}
function tokenRescueNum(id,def,lo,hi){const el=document.getElementById(id);let v=Number((el&&el.value)||def);if(!Number.isFinite(v))v=def;if(lo!==undefined)v=Math.max(lo,v);if(hi!==undefined)v=Math.min(hi,v);return v}
function tokenRescuePanelId(){const panel=currentPanel();return(panel&&panel.id)||ACTIVE_PANEL_ID||""}
function tokenRescueSelectedNames(){const panelId=tokenRescuePanelId();const out=[];for(const raw of Array.from(SEL)){const text=String(raw||"");let pid="",name=text;if(text.includes("::")){const parts=text.split("::");pid=parts.shift()||"";name=parts.join("::")}if(panelId&&pid&&pid!==panelId)continue;name=String(name||"").trim();if(name&&!out.includes(name))out.push(name)}return out}
function tokenRescuePayload(extra={}){return{config:rcfg(),panel_id:tokenRescuePanelId(),threshold_days:tokenRescueNum("tokenRescueThreshold",3,0,365),canary_size:Math.round(tokenRescueNum("tokenRescueCanary",5,1,50)),max_batch:Math.round(tokenRescueNum("tokenRescueMaxBatch",50,1,500)),min_refresh_age_hours:tokenRescueNum("tokenRescueMinAge",24,0,720),install_first:!!(document.getElementById("tokenRescueInstallFirst")||{}).checked,...extra}}
function tokenRescueInner(result){if(!result||typeof result!=="object")return null;if(result.parsed_output&&typeof result.parsed_output==="object")return result.parsed_output;const out=String(result.output||"").trim();if(!out)return null;try{return JSON.parse(out)}catch(_){for(const line of out.split(/\r?\n/).reverse()){const t=line.trim();if(t.startsWith("{")&&t.endsWith("}")){try{return JSON.parse(t)}catch(__){}}}}return null}
function tokenRescueMessage(d){const parts=[];if(d.message)parts.push(d.message);const results=Array.isArray(d.results)?d.results:[];for(const r of results){const inner=tokenRescueInner(r);const head=`${r.panel||"-"} / ${r.server||"-"}`;if(inner){const can=inner.canary||{};const bat=inner.batch||{};const filter=inner.candidate_filter||{};parts.push(`${head}: decision=${inner.decision||"-"} candidates=${inner.candidate_count||0} skipped_recent=${Number(filter.skipped_recent||0)} refreshed=${Number(can.refreshed||0)+Number(bat.refreshed||0)} failed=${Number(can.failed||0)+Number(bat.failed||0)} quarantined=${Number(can.quarantined||0)+Number(bat.quarantined||0)} circuit=${inner.circuit_open?"OPEN":"ok"}`)}else{parts.push(`${head}: ${r.ok?"ok":"failed"}${r.error?` · ${r.error}`:""}`)}}return parts.join("；")||"完成"}
function tokenRescueOutput(d){const out=document.getElementById("tokenRescueOutput");if(!out)return;const safe={...d};if(safe.state)delete safe.state;out.textContent=JSON.stringify(safe,null,2);out.classList.add("active")}
async function tokenRescue(action,extra={},ask=""){const line=document.getElementById("tokenRescueLine");try{const panelId=tokenRescuePanelId();if(action!=="status"&&!panelId){alert("请先在上方选择一个 CPA 工作区；急救默认只作用单个面板。");return}if(ask&&!window.confirm(ask))return;const payload=tokenRescuePayload(extra);line.textContent="Token 急救执行中，请等待...";const path=action==="status"?"/api/token-rescue/status":(action==="scan"?"/api/token-rescue/scan":"/api/token-rescue/run");const d=await j(path,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(payload)});if(d.state)sync(d.state);line.textContent=tokenRescueMessage(d);tokenRescueOutput(d)}catch(e){if(e.code===401){showLogin(e.message);return}line.textContent=`Token 急救失败: ${e.message}`}}
let AUTO_PROGRESS_TIMER=null;
function startAutoProgressPoll(){if(AUTO_PROGRESS_TIMER)return;showProgressBar();AUTO_PROGRESS_TIMER=setInterval(async()=>{try{await pollProgressOnce()}catch(_){}},1000)}
function stopAutoProgressPoll(){if(AUTO_PROGRESS_TIMER){clearInterval(AUTO_PROGRESS_TIMER);AUTO_PROGRESS_TIMER=null}hideProgressBar()}
document.getElementById("keyword").addEventListener("input",draw);document.getElementById("statusFilter").addEventListener("change",draw);
document.getElementById("rowsBody").addEventListener("change",e=>{if(ACTIONS_COLLAPSED)return;const n=e.target&&e.target.dataset&&e.target.dataset.key;if(!n)return;e.target.checked?SEL.add(n):SEL.delete(n);draw()});
document.getElementById("rowsBody").addEventListener("dblclick",e=>{if(ACTIONS_COLLAPSED)return;const tr=e.target.closest("tr[data-key]");if(!tr)return;const n=tr.dataset.key;SEL.has(n)?SEL.delete(n):SEL.add(n);draw()});
document.getElementById("sectionNav").addEventListener("click",e=>{const btn=e.target.closest("[data-target]");if(!btn)return;scrollToSection(btn.dataset.target||"")});
document.getElementById("panelTabs").addEventListener("click",async e=>{const btn=e.target.closest("[data-panel-id]");if(!btn||btn.disabled)return;await setActivePanel(btn.dataset.panelId||"")});
document.getElementById("panelManagerList").addEventListener("click",async e=>{const btn=e.target.closest("[data-panel-action]");if(!btn)return;const action=btn.dataset.panelAction||"";const panelId=btn.dataset.panelId||"";if(action==="switch"){await setActivePanel(panelId);return}if(action==="edit"){openPanelEditor(panelId);return}const cfg=applyCurrentWorkspaceToConfig();const panels=configuredPanels(cfg);const idx=panelIndexById(panelId,cfg);if(idx<0)return;if(action==="duplicate"){const src=panels[idx]||{};const clone={...src,id:`${src.id||panelId}-copy`,name:`${src.name||"面板"} 副本`,enabled:src.enabled!==false};panels.splice(idx+1,0,clone);upsertPanels(panels,clone.id);renderWorkspaceFields();head();draw();await persistConfig("面板已复制");return}if(action==="delete"){if(!window.confirm(`确认删除工作区「${(panels[idx]&&panels[idx].name)||panelId}」？`))return;const removed=panels[idx];panels.splice(idx,1);if(!panels.length){const nextCfg=normalizeConfig(FULL_CONFIG);applyPanelViewToRoot(nextCfg,removed);nextCfg.panels=[];FULL_CONFIG=normalizeConfig(nextCfg);ACTIVE_PANEL_ID="";writePanelsTextarea(FULL_CONFIG)}else{const fallback=panels.find(p=>p.enabled!==false)||panels[0];upsertPanels(panels,(ACTIVE_PANEL_ID===panelId&&fallback)?fallback.id:ACTIVE_PANEL_ID)}renderWorkspaceFields();head();draw();await persistConfig("面板已删除")}});
document.getElementById("panelManagerList").addEventListener("change",async e=>{const input=e.target.closest('[data-panel-toggle="enabled"]');if(!input)return;const panelId=input.dataset.panelId||"";const enabled=!!input.checked;const cfg=applyCurrentWorkspaceToConfig();const panels=configuredPanels(cfg);const idx=panelIndexById(panelId,cfg);if(idx<0)return;panels[idx]={...panels[idx],enabled};const fallback=enabled?panelId:((ACTIVE_PANEL_ID===panelId?(panels.find(p=>p.id!==panelId&&p.enabled!==false)||panels.find(p=>p.id!==panelId)||{}).id:ACTIVE_PANEL_ID)||"");upsertPanels(panels,fallback);renderWorkspaceFields();head();draw();await persistConfig(enabled?"面板已启用":"面板已停用")});
document.getElementById("btnSelectAll").onclick=()=>{for(const r of frows())SEL.add(r.row_key);draw()};
document.getElementById("btnSelectNone").onclick=()=>{SEL.clear();draw()};
document.getElementById("btnRefreshTop").onclick=()=>run("refresh");
document.getElementById("btnManualPatrol").onclick=()=>run("manual_patrol");
document.getElementById("btnCheck401").onclick=()=>run("check_401");
document.getElementById("btnCheckQuota").onclick=()=>run("check_quota");
document.getElementById("btnCheckAll").onclick=()=>run("check_all");
document.getElementById("btnFrontierQuota").onclick=()=>run("frontier_quota_check");
document.getElementById("btnQuotaRecheckDue").onclick=()=>run("quota_recheck_due");
document.getElementById("btnDiscoveryQuotaProbe").onclick=()=>run("discovery_quota_probe",false,"只会小批量、低并发探测已入 D 桶但缺 reset_at 的发现层账号。确认执行当前面板慢探测？");
document.getElementById("btn401Rescue").onclick=()=>run("rescue_401",false,"立即执行当前面板401救援复查？会先调用 CPA 刷新/重取 AT；仍为401则保留启用并最低优先级继续接管。");
document.getElementById("btnTokenRescueStatus").onclick=()=>tokenRescue("status");
document.getElementById("btnTokenRescueScan").onclick=()=>tokenRescue("scan");
document.getElementById("btnTokenRescueRun").onclick=()=>tokenRescue("run",{apply:true},"确认对当前面板执行 Token 早救？会按 Canary 先试少量账号，异常会熔断。");
document.getElementById("btnTokenRescueTakeover").onclick=()=>tokenRescue("run",{apply:true,force_all:true},"确认接管强刷当前面板？会无视到期时间，但仍只按本次上限、单线程、Canary+熔断执行，并跳过防重复小时内已刷/已尝试账号。");
document.getElementById("btnTokenRescueDead").onclick=()=>tokenRescue("run",{apply:true,include_disabled:true,disabled_only:true,force_all:true},"确认对当前面板执行“死亡账号强救”？仅尝试已停用/死亡账号；无效或复用的 refresh_token 会被隔离。");
document.getElementById("btnTokenRescueSelected").onclick=()=>{const names=tokenRescueSelectedNames();if(!names.length){alert("请先展开手动操作并勾选要急救的账号");return}tokenRescue("run",{apply:true,include_disabled:true,force_all:true,names},"确认急救当前面板已选中的账号？会强制刷新这些账号的 token。")};
document.getElementById("btnDbSync").onclick=()=>run("db_sync");
document.getElementById("btnClose").onclick=()=>run("close",true);
document.getElementById("btnRecover").onclick=()=>run("recover_closed",false);
document.getElementById("btnAddStandby").onclick=()=>run("add_standby",true);
document.getElementById("btnRemoveStandby").onclick=()=>run("remove_standby",true);
document.getElementById("btnDelete").onclick=()=>run("delete",true,"确认永久删除选中账号？此操作不可恢复。");
document.getElementById("btnAutoStart").onclick=async()=>{
await run("auto_start");startAutoProgressPoll();
};
document.getElementById("btnAutoStop").onclick=async()=>{
await run("auto_stop");stopAutoProgressPoll();
};
document.getElementById("btnPanelAdd").onclick=()=>openPanelEditor();
document.getElementById("btnPanelEditorCancel").onclick=()=>closePanelEditor();
document.getElementById("btnPanelEditorSave").onclick=async()=>{await savePanelEditor()};
document.getElementById("panelEditorMask").onclick=e=>{if(e.target.id==="panelEditorMask")closePanelEditor()};
document.getElementById("btnToggleSettings").onclick=()=>{SETTINGS_COLLAPSED=!SETTINGS_COLLAPSED;renderSettingsVisibility()};
document.getElementById("btnToggleActions").onclick=()=>{ACTIONS_COLLAPSED=!ACTIONS_COLLAPSED;renderActionsVisibility();head(AUTO_STATE,true);draw()};
document.getElementById("btnToggleDetails").onclick=()=>{DETAILS_COLLAPSED=!DETAILS_COLLAPSED;renderDetailsVisibility();head(AUTO_STATE,true);draw()};
document.getElementById("btnSaveConfig").onclick=async()=>{const panel=currentPanel();await persistConfig(()=>buildAutoSettingsMessage((panel&&panel.id)||""))};
document.getElementById("btnExportCredentialIssue").onclick=async()=>{await export401Review("credential_issue")};
document.getElementById("btnExportDeactivated").onclick=async()=>{await export401Review("deactivated")};
document.getElementById("btnHelp").onclick=()=>document.getElementById("helpMask").style.display="flex";
document.getElementById("btnHelpClose").onclick=()=>document.getElementById("helpMask").style.display="none";
document.getElementById("helpMask").onclick=e=>{if(e.target.id==="helpMask")e.target.style.display="none"};
document.getElementById("btnLoginClear").onclick=()=>{document.getElementById("loginUser").value="";document.getElementById("loginPass").value="";const otp=document.getElementById("loginOtp");if(otp)otp.value="";document.getElementById("loginErr").textContent=""};
document.getElementById("btnDoLogin").onclick=async()=>{try{const username=(document.getElementById("loginUser").value||"").trim();const password=document.getElementById("loginPass").value||"";const otpCode=((document.getElementById("loginOtp")||{}).value||"").trim();if(!username||!password){document.getElementById("loginErr").textContent="请输入账号和密码";return}if(AUTH.otp_required&&!otpCode){document.getElementById("loginErr").textContent=`请输入 ${AUTH.otp_digits||6} 位动态码`;return}await j("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username,password,otp_code:otpCode})});document.getElementById("loginPass").value="";if(document.getElementById("loginOtp"))document.getElementById("loginOtp").value="";await loadAuthState();const d=await j("/api/state");sync(d.state||d);document.getElementById("actionLine").textContent="就绪"}catch(e){document.getElementById("loginErr").textContent=e.message||"登录失败"}};
document.getElementById("btnLogout").onclick=async()=>{try{await j("/api/auth/logout",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"})}catch(_){}showLogin("已退出登录")};
initScenePicker();
renderActionsVisibility();
renderDetailsVisibility();
renderSectionNav();
window.addEventListener("scroll",syncSectionNavActive,{passive:true});
window.addEventListener("resize",syncSectionNavActive);
(async()=>{try{await loadAuthState();if(AUTH.enabled&&!AUTH.authenticated){document.getElementById("actionLine").textContent="请先登录";return}const d=await j("/api/state");sync(d.state||d);
/* 如果自动巡检正在运行，自动开启进度轮询 */
if(d.state&&d.state.auto&&d.state.auto.running)startAutoProgressPoll();
}catch(e){document.getElementById("actionLine").textContent=`初始化失败: ${e.message}`}})();
</script></body></html>"""


# ─────────────────────────────────────────────────────────────────
# HTTP Server
# ─────────────────────────────────────────────────────────────────

def run_web_mode(host, port, no_browser, ns):
    state = WebState(ns, ns["load_config"](ns["CONFIG_PATH"]), ns["CONFIG_PATH"])
    public_host = str(host or "").strip()
    if public_host in ("", "0.0.0.0", "::"):
        public_host = "127.0.0.1"
    if ":" in public_host and not public_host.startswith("["):
        public_host = f"[{public_host}]"
    state.cpamanager_base = f"http://{public_host}:{int(port)}"
    state.sync_auto_runtime_with_config(startup=True)
    auth = AuthManager(state.conf, ns["CONFIG_PATH"], state._save)
    BaseHTTPRequestHandler = ns["BaseHTTPRequestHandler"]
    ThreadingHTTPServer = ns["ThreadingHTTPServer"]

    def sync_auth_runtime():
        auth.refresh(state.conf, config_exists=os.path.exists(str(ns["CONFIG_PATH"])))

    def _json_from_text(text):
        raw = str(text or "").strip()
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:
            pass
        for line in reversed(raw.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    return json.loads(line)
                except Exception:
                    continue
        return None

    def _tail_text(text, limit=4000):
        raw = str(text or "")
        if len(raw) <= int(limit):
            return raw
        return raw[-int(limit):]

    def _token_rescue_inner(item):
        if not isinstance(item, dict):
            return None
        parsed = item.get("parsed_output")
        if isinstance(parsed, dict):
            return parsed
        return _json_from_text(item.get("output") or "")

    def _token_rescue_phase_total(inner, key):
        total = 0
        if not isinstance(inner, dict):
            return 0
        for phase_name in ("canary", "batch"):
            phase = inner.get(phase_name)
            if isinstance(phase, dict):
                try:
                    total += int(phase.get(key) or 0)
                except Exception:
                    pass
        return total

    def _token_rescue_message(command, results, command_ok):
        results = [x for x in (results or []) if isinstance(x, dict)]
        if command == "status":
            installed = sum(1 for x in results if "script=installed" in str(x.get("output") or ""))
            cron = sum(1 for x in results if "cron=installed" in str(x.get("output") or ""))
            return f"Token急救守护状态: script={installed}/{len(results)} cron={cron}/{len(results)}"
        candidates = refreshed = failed = quarantined = 0
        skipped_recent = 0
        circuit_open = 0
        for item in results:
            inner = _token_rescue_inner(item)
            if not isinstance(inner, dict):
                continue
            try:
                candidates += int(inner.get("candidate_count") or 0)
            except Exception:
                pass
            try:
                skipped_recent += int(((inner.get("candidate_filter") or {}).get("skipped_recent")) or 0)
            except Exception:
                pass
            refreshed += _token_rescue_phase_total(inner, "refreshed")
            failed += _token_rescue_phase_total(inner, "failed")
            quarantined += _token_rescue_phase_total(inner, "quarantined")
            if inner.get("circuit_open"):
                circuit_open += 1
        label = "扫描" if command == "scan" else "刷新急救"
        status = "完成" if command_ok else "有失败"
        tail = f" 熔断面板={circuit_open}" if circuit_open else ""
        skip_part = f" 跳过近期={skipped_recent}" if skipped_recent else ""
        return f"Token{label}{status}: 候选={candidates}{skip_part} 刷新成功={refreshed} 失败={failed} 隔离={quarantined}{tail}"

    def token_rescue_action(command, payload):
        payload = payload or {}
        command = str(command or "").strip().lower()
        if command not in {"status", "scan", "run"}:
            raise RuntimeError(f"unsupported token rescue command: {command}")
        if payload.get("config"):
            state.update_conf(payload.get("config") or {})
            sync_auth_runtime()
        panel_id = str(payload.get("panel_id") or payload.get("active_panel_id") or "").strip()
        if panel_id and not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,120}$", panel_id):
            raise RuntimeError("panel_id 格式不安全")
        if command in {"scan", "run"} and not panel_id and not _b(payload.get("all_panels_confirmed")):
            raise RuntimeError("Token急救默认必须指定单个 panel_id；如需全量面板请显式确认 all_panels_confirmed=true")
        if command == "run" and not _b(payload.get("apply")):
            raise RuntimeError("刷新急救需要 apply=true")
        threshold_days = max(0.0, min(365.0, float(payload.get("threshold_days") if payload.get("threshold_days") not in (None, "") else 3.0)))
        canary_size = _i(payload.get("canary_size"), 5, 1, 50)
        max_batch = _i(payload.get("max_batch"), 50, 1, 500)
        min_refresh_age_hours = max(0.0, min(720.0, float(payload.get("min_refresh_age_hours") if payload.get("min_refresh_age_hours") not in (None, "") else 0.0)))
        timeout_seconds = _i(payload.get("timeout_seconds"), 1900, 30, 7200)
        names = []
        for item in _names(payload.get("names") or payload.get("selected_rows")):
            name = item
            if "::" in name:
                maybe_panel, maybe_name = name.split("::", 1)
                if panel_id and maybe_panel and maybe_panel != panel_id:
                    continue
                name = maybe_name
            name = str(name or "").strip()
            if not name:
                continue
            if len(name) > 260:
                raise RuntimeError("选中账号名称过长")
            if name not in names:
                names.append(name)
        if len(names) > 500:
            raise RuntimeError("一次最多急救 500 个指定账号")
        if not os.path.isfile(TOKEN_RESCUE_SSH_SCRIPT):
            raise RuntimeError(f"token rescue ssh script missing: {TOKEN_RESCUE_SSH_SCRIPT}")
        args = [
            sys.executable or "python3",
            TOKEN_RESCUE_SSH_SCRIPT,
            command,
            "--threshold-days", str(threshold_days),
            "--canary-size", str(canary_size),
            "--max-batch", str(max_batch),
            "--min-refresh-age-hours", str(min_refresh_age_hours),
        ]
        if panel_id:
            args += ["--panel", panel_id]
        if command == "run":
            args += ["--apply", "--yes"]
        if _b(payload.get("install_first", command in {"scan", "run"})):
            args.append("--install-first")
        if _b(payload.get("include_disabled")):
            args.append("--include-disabled")
        if _b(payload.get("disabled_only")):
            args.append("--disabled-only")
        if _b(payload.get("force_all")):
            args.append("--force-all")
        for name in names:
            args += ["--name", name]
        acquired = False
        panel_name = ""
        if panel_id:
            with state.lock:
                panel_name = str((state.panel_defs.get(panel_id) or {}).get("name") or panel_id).strip()
        if command in {"scan", "run"}:
            acquired = state._run_gate_claim("token_rescue_run" if command == "run" else "token_rescue_scan", source="manual", panel_id=panel_id, panel_name=panel_name, wait=False)
            if not acquired:
                raise OperationBusyError(state._run_gate_busy_message())
        try:
            try:
                proc = subprocess.run(
                    args,
                    cwd=os.path.dirname(TOKEN_RESCUE_SSH_SCRIPT),
                    capture_output=True,
                    timeout=timeout_seconds,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f"Token急救执行超时（>{timeout_seconds}s），请稍后查看远端日志/报告") from exc
            stdout = proc.stdout.decode("utf-8", errors="ignore")
            stderr = proc.stderr.decode("utf-8", errors="ignore")
            parsed = _json_from_text(stdout) or {}
            results = list(parsed.get("results") or []) if isinstance(parsed, dict) else []
            for item in results:
                if not isinstance(item, dict):
                    continue
                inner = _json_from_text(item.get("output") or "")
                if isinstance(inner, dict):
                    item["parsed_output"] = inner
                elif command == "status":
                    output = str(item.get("output") or "")
                    item["parsed_status"] = {
                        "script_installed": "script=installed" in output,
                        "cron_installed": "cron=installed" in output,
                    }
            command_ok = proc.returncode == 0 and bool(parsed.get("ok", proc.returncode == 0) if isinstance(parsed, dict) else proc.returncode == 0)
            response = {
                "ok": True,
                "command_ok": bool(command_ok),
                "returncode": proc.returncode,
                "command": command,
                "panel_id": panel_id,
                "threshold_days": threshold_days,
                "canary_size": canary_size,
                "max_batch": max_batch,
                "min_refresh_age_hours": min_refresh_age_hours,
                "names_count": len(names),
                "message": _token_rescue_message(command, results, command_ok),
                "results": results,
            }
            if stderr.strip():
                response["stderr_tail"] = _tail_text(stderr)
            if not results and stdout.strip():
                response["stdout_tail"] = _tail_text(stdout)
            if command == "run" and command_ok and _b(payload.get("refresh_state", True)):
                try:
                    response["refresh_after"] = state.refresh(panel_id=panel_id or None)
                    response["state"] = state.snapshot()
                except Exception as exc:
                    response["refresh_error"] = str(exc)
            return response
        finally:
            if acquired:
                state._run_gate_release()

    def action(payload):
        payload = payload or {}
        a = str(payload.get("action") or "state").strip().lower()
        names = payload.get("selected_rows")
        if names is None:
            names = payload.get("selected_names")
        panel_id = str(payload.get("active_panel_id") or payload.get("panel_id") or "").strip()
        limit = _i(payload.get("limit"), 100, 1, 5000)
        gated_actions = {
            "refresh",
            "db_sync",
            "check_401",
            "check_quota",
            "check_all",
            "frontier_quota_check",
            "quota_recheck_due",
            "discovery_quota_probe",
            "priority_sync",
            "rescue_401",
            "manual_patrol",
            "close",
            "recover_closed",
            "add_standby",
            "remove_standby",
            "delete",
            "auto_start",
        }
        acquired = False
        panel_name = ""
        if panel_id:
            with state.lock:
                panel_name = str((state.panel_defs.get(panel_id) or {}).get("name") or panel_id).strip()
        if a in gated_actions:
            acquired = state._run_gate_claim(a, source="manual", panel_id=panel_id, panel_name=panel_name, wait=False)
            if not acquired:
                raise OperationBusyError(state._run_gate_busy_message())
        try:
            state.update_conf(payload.get("config") or {})
            sync_auth_runtime()
            if a == "state":
                return {"ok": True, "message": "ok", "state": state.snapshot()}
            if a == "refresh":
                d = state.refresh(panel_id=panel_id or None)
                return {"ok": True, "message": f"刷新完成: {d.get('loaded', 0)} 条", "state": state.snapshot(), "data": d}
            if a == "db_sync":
                d = state.refresh(panel_id=panel_id or None)
                snapshot = state.snapshot()
                db_data = snapshot.get("credential_db") or {}
                target_summary = db_data.get("global") or {}
                if panel_id:
                    target_summary = (db_data.get("panels") or {}).get(panel_id) or target_summary
                msg = (
                    f"状态库同步完成: loaded={d.get('loaded', 0)} "
                    f"present={target_summary.get('present_remote', 0)} "
                    f"401={target_summary.get('invalid_401', 0)} "
                    f"quota={target_summary.get('quota_exhausted', 0)}"
                )
                return {"ok": True, "message": msg, "state": snapshot, "data": {"loaded": d.get("loaded", 0), "credential_db": db_data}}
            if a == "check_401":
                d = state.check401(names, panel_id=panel_id or None)
                return {"ok": True, "message": f"401检测完成: 检测={d.get('checked', 0)} 无效={d.get('invalid_401', 0)}", "state": state.snapshot(), "data": d}
            if a == "check_quota":
                d = state.check_quota(names, panel_id=panel_id or None)
                return {"ok": True, "message": d.get("message") or QUOTA_CHECKS_DISABLED_MESSAGE, "state": state.snapshot(), "data": d}
            if a == "check_all":
                d = state.check_all(names, panel_id=panel_id or None)
                if d.get("quota_disabled"):
                    msg = f"联合检测已切换为401-only: 检测={d.get('checked', 0)} 401={d.get('invalid_401', 0)}"
                else:
                    msg = f"联合检测完成: 检测={d.get('checked', 0)} 401={d.get('invalid_401', 0)} 额度={d.get('invalid_quota', 0)}"
                return {"ok": True, "message": msg, "state": state.snapshot(), "data": d}
            if a == "frontier_quota_check":
                problem_limit = None if payload.get("limit") in (None, "", 0) else limit
                d = state.frontier_quota_check(limit=problem_limit, panel_id=panel_id or None)
                msg = (
                    f"有问题凭证处理完成: 发现={d.get('problem_total', d.get('selected', 0))} "
                    f"401={d.get('invalid_401', 0)} 保持启用/降权={d.get('handled_401', 0)} "
                    f"额度={d.get('invalid_quota', 0)} priority更新={d.get('priority_updated', 0)} "
                    f"其他暂不处理={d.get('other_problem', 0)}"
                )
                return {"ok": True, "message": msg, "state": state.snapshot(), "data": d}
            if a == "quota_recheck_due":
                d = state.quota_recheck_due(limit=limit, panel_id=panel_id or None)
                msg = f"到点恢复检查完成: 检测={d.get('checked', 0)} 恢复={d.get('recovered', 0)} 仍耗尽={d.get('still_quota', 0)} priority更新={d.get('priority_updated', 0)}"
                return {"ok": True, "message": msg, "state": state.snapshot(), "data": d}
            if a == "discovery_quota_probe":
                probe_limit = None if payload.get("limit") in (None, "", 0) else limit
                d = state.discovery_quota_probe(limit=probe_limit, panel_id=panel_id or None)
                msg = (
                    f"发现层 reset_at 慢探测完成: 检测={d.get('checked', 0)} "
                    f"拿到reset_at={d.get('reset_found', 0)} 额度低层={d.get('invalid_quota', 0)} "
                    f"priority更新={d.get('priority_updated', 0)}"
                )
                if int(d.get("skipped_runtime") or 0) > 0:
                    msg += f" 筛选跳过={d.get('skipped_runtime', 0)}"
                if int(d.get("error_count") or 0) > 0:
                    msg += f" 异常={d.get('error_count', 0)}"
                return {"ok": True, "message": msg, "state": state.snapshot(), "data": d}
            if a == "priority_sync":
                panels = state._select_target_panels({}, allow_all=True, panel_id=panel_id or None)
                panel_results = []
                totals = {"updated": 0, "failed": 0, "selected": 0, "rate_limited": 0, "panels": len(panels), "error_count": 0}
                for idx, total, pid, panel, target_state, _ in panels:
                    state._set_active_panel(pid, idx, total)
                    try:
                        if _b(payload.get("management_only", payload.get("priority_management_only", False))):
                            item = target_state.priority_only_sync_via_management(limit=payload.get("limit") or 2000)
                            item["fallback"] = "management_api_priority_only"
                        else:
                            try:
                                item = state._run_priority_sync_ssh(panel_id=pid)
                            except Exception as sync_ssh_exc:
                                item = target_state.priority_only_sync_via_management(limit=payload.get("limit") or 2000)
                                item["fallback"] = "management_api_priority_only"
                                item["ssh_error"] = str(sync_ssh_exc)
                        panel_results.append({
                            "panel_id": pid,
                            "panel_name": panel.get("name") or pid,
                            "ok": True,
                            **item,
                        })
                        totals["updated"] += int(item.get("updated") or item.get("changed") or 0)
                        totals["failed"] += int(item.get("failed") or 0)
                        totals["selected"] += int(item.get("selected") or 0)
                        totals["rate_limited"] += int(item.get("rate_limited") or item.get("skipped_rate_limited") or 0)
                    except Exception as exc:
                        panel_results.append({
                            "panel_id": pid,
                            "panel_name": panel.get("name") or pid,
                            "ok": False,
                            "error": str(exc),
                        })
                        totals["failed"] += 1
                        totals["error_count"] += 1
                    finally:
                        state._clear_active_panel()
                d = {**totals, "panel_results": panel_results}
                msg = (
                    f"优先级同步完成: panels={d.get('panels', 0)} selected={d.get('selected', 0)} "
                    f"updated={d.get('updated', 0)} failed={d.get('failed', 0)}"
                )
                if int(d.get("rate_limited") or 0) > 0:
                    msg += f" 限速跳过={d.get('rate_limited', 0)}"
                return {"ok": True, "message": msg, "state": state.snapshot(), "data": d}
            if a == "rescue_401":
                rescue_limit = None if payload.get("limit") in (None, "", 0) else limit
                d = state.rescue_401_queue(force=_b(payload.get("force")), limit=rescue_limit, panel_id=panel_id or None)
                msg = (
                    f"401救援完成: 复查={d.get('checked', 0)} 恢复={d.get('recovered', 0)} "
                    f"归档={d.get('archived', 0)} 暂留={d.get('retry_later', 0)}"
                )
                if int(d.get("error_count") or 0) > 0:
                    msg += f" 异常面板={d.get('error_count', 0)}"
                return {"ok": True, "message": msg, "state": state.snapshot(), "data": d}
            if a == "manual_patrol":
                d = state.manual_patrol_once(panel_id=panel_id or None)
                return {
                    "ok": True,
                    "message": (
                        f"手动大巡检完成: 面板={d.get('panels', 0)} 检测={d.get('checked', 0)} "
                        f"401={d.get('invalid_401', 0)} "
                        f"处理401={d.get('handled_401', 0)} "
                        f"额度={d.get('invalid_quota', 0)} "
                        f"处理额度={d.get('handled_quota', 0)} "
                        f"priority重写={d.get('priority_sync_ok', 0)}"
                        + (f" 异常面板={d.get('error_count', 0)}" if int(d.get("error_count") or 0) > 0 else "")
                    ),
                    "state": state.snapshot(),
                    "data": d,
                }
            if a == "close":
                d = state.close(names, track_progress=True, panel_id=panel_id or None)
                return {"ok": True, "message": f"关闭完成: 成功={d.get('success', 0)} 失败={d.get('failed', 0)}", "state": state.snapshot(), "data": d}
            if a == "recover_closed":
                d = state.recover_closed_accounts(names, panel_id=panel_id or None)
                return {"ok": True, "message": f"恢复已关闭完成: 开启={d.get('enabled', 0)} 转备用={d.get('to_standby', 0)}", "state": state.snapshot(), "data": d}
            if a == "add_standby":
                d = state.add_standby(names, panel_id=panel_id or None)
                return {"ok": True, "message": f"已加入备用池: {d.get('added', 0)}", "state": state.snapshot(), "data": d}
            if a == "remove_standby":
                d = state.promote_standby(names, panel_id=panel_id or None)
                return {"ok": True, "message": f"备用转活跃完成: 开启={d.get('enabled', 0)} 401={d.get('moved_401', 0)} 已关闭={d.get('moved_closed', 0)}", "state": state.snapshot(), "data": d}
            if a == "delete":
                d = state.delete(names, panel_id=panel_id or None)
                return {"ok": True, "message": f"删除完成: 成功={d.get('success', 0)} 失败={d.get('failed', 0)}", "state": state.snapshot(), "data": d}
            if a == "auto_start":
                d = state.auto_start()
                return {"ok": True, "message": "自动调度已启动" if d.get("started") else "自动调度已在运行", "state": state.snapshot(), "data": d}
            if a == "auto_stop":
                d = state.auto_stop_now()
                return {"ok": True, "message": "自动调度已停止", "state": state.snapshot(), "data": d}
            if a == "auto_status":
                return {"ok": True, "message": "ok", "state": state.snapshot()}
            raise RuntimeError(f"unsupported action: {a}")
        finally:
            if acquired:
                state._run_gate_release()

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, payload, ct="application/json; charset=utf-8", extra_headers=None):
            if isinstance(payload, (dict, list)):
                data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            elif isinstance(payload, str):
                data = payload.encode("utf-8")
            elif isinstance(payload, (bytes, bytearray)):
                data = bytes(payload)
            else:
                data = b""
            extra_headers = list(extra_headers or [])
            existing = {str(k).lower() for k, _ in extra_headers}
            compressible = (
                len(data) >= 1024
                and "content-encoding" not in existing
                and "gzip" in str(self.headers.get("Accept-Encoding") or "").lower()
                and (
                    str(ct or "").startswith("text/")
                    or "json" in str(ct or "")
                    or "javascript" in str(ct or "")
                    or "css" in str(ct or "")
                )
            )
            if compressible:
                data = gzip.compress(data, compresslevel=5)
                extra_headers.append(("Content-Encoding", "gzip"))
                extra_headers.append(("Vary", "Accept-Encoding"))
                existing.update({"content-encoding", "vary"})
            self.send_response(code)
            self.send_header("Content-Type", ct)
            if "cache-control" not in existing:
                self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(data)))
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(str(k), str(v))
            self.end_headers()
            if data:
                self.wfile.write(data)

        def _read_json(self):
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                n = 0
            if n <= 0:
                return {}
            raw = self.rfile.read(n)
            try:
                return json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                return {}

        def _need_auth(self):
            return not auth.is_authenticated(self.headers)

        def do_GET(self):
            parsed = urlsplit(self.path)
            path = parsed.path
            if path == "/":
                self._send(200, WEB_PAGE, ct="text/html; charset=utf-8"); return
            if path.startswith("/wallpapers/"):
                name = os.path.basename(path)
                if not name:
                    self._send(404, {"ok": False, "error": "not found"}); return
                root = os.path.realpath(WEB_WALLPAPER_DIR)
                target = os.path.realpath(os.path.join(root, name))
                if not target.startswith(root + os.sep) or not os.path.isfile(target):
                    self._send(404, {"ok": False, "error": "not found"}); return
                ext = os.path.splitext(target)[1].lower()
                ct = "image/jpeg" if ext in (".jpg", ".jpeg") else ("image/png" if ext == ".png" else "application/octet-stream")
                try:
                    with open(target, "rb") as fh:
                        payload = fh.read()
                except Exception as e:
                    self._send(500, {"ok": False, "error": str(e)}); return
                self._send(200, payload, ct=ct, extra_headers=[("Cache-Control", "public, max-age=86400")]); return
            if path.startswith("/api/auth/state"):
                sync_auth_runtime(); self._send(200, auth.auth_state(self.headers)); return
            if path.startswith("/api/review-401-export"):
                if self._need_auth():
                    self._send(401, {"ok": False, "error": "unauthorized"}); return
                query = parse_qs(parsed.query)
                panel_id = str((query.get("panel_id") or [""])[0] or "").strip()
                reason_kind = str((query.get("reason_kind") or [""])[0] or "").strip()
                payload = state.review_401_export_payload(panel_id=panel_id or None, reason_kind=reason_kind or None)
                panel_part = _panel_slug(payload.get("panel_id") or "all-panels") or "all-panels"
                reason_part = _panel_slug(payload.get("reason_kind") or "all") or "all"
                filename = f"review-401-{panel_part}-{reason_part}.json"
                self._send(200, payload, extra_headers=[("Content-Disposition", f"attachment; filename=\"{filename}\"")]); return
            if path.startswith("/api/progress"):
                if self._need_auth():
                    self._send(401, {"ok": False, "error": "unauthorized"}); return
                self._send(200, {"ok": True, "progress": state.progress_snapshot()}); return
            if path.startswith("/api/token-rescue/status"):
                if self._need_auth():
                    self._send(401, {"ok": False, "error": "unauthorized"}); return
                query = parse_qs(parsed.query)
                panel_id = str((query.get("panel_id") or [""])[0] or "").strip()
                try:
                    self._send(200, token_rescue_action("status", {"panel_id": panel_id}))
                except Exception as e:
                    self._send(500, {"ok": False, "error": str(e)})
                return
            if path.startswith("/api/state"):
                if self._need_auth():
                    self._send(401, {"ok": False, "error": "unauthorized"}); return
                self._send(200, {"ok": True, "state": state.snapshot()}); return
            self._send(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            parsed = urlsplit(self.path)
            path = parsed.path
            if path == "/api/auth/login":
                sync_auth_runtime()
                body = self._read_json()
                ret = auth.login(body.get("username"), body.get("password"), body.get("otp_code"))
                if not ret.get("ok"):
                    self._send(401, {"ok": False, "error": ret.get("error") or "登录失败", **auth.auth_state(self.headers)}); return
                token = str(ret.get("token") or "")
                secure_cookie = auth.request_is_secure(self.headers)
                self._send(200, {"ok": True, "message": "登录成功", **auth.auth_state(self.headers)},
                           extra_headers=[("Set-Cookie", auth.cookie_header(token, secure=secure_cookie))] if token else None); return
            if path == "/api/auth/logout":
                auth.logout(self.headers)
                self._send(200, {"ok": True, "message": "已退出"},
                           extra_headers=[("Set-Cookie", auth.cookie_header("", secure=auth.request_is_secure(self.headers)))]); return
            if path.startswith("/api/token-rescue/"):
                if self._need_auth():
                    self._send(401, {"ok": False, "error": "unauthorized"}); return
                try:
                    command = path.rsplit("/", 1)[-1].strip().lower()
                    self._send(200, token_rescue_action(command, self._read_json()))
                except OperationBusyError as e:
                    self._send(409, {"ok": False, "error": str(e)})
                except Exception as e:
                    self._send(500, {"ok": False, "error": str(e)})
                return
            if path != "/api/run":
                self._send(404, {"ok": False, "error": "not found"}); return
            if self._need_auth():
                self._send(401, {"ok": False, "error": "unauthorized"}); return
            try:
                self._send(200, action(self._read_json()))
            except OperationBusyError as e:
                self._send(409, {"ok": False, "error": str(e)})
            except Exception as e:
                self._send(500, {"ok": False, "error": str(e)})

        def log_message(self, *args):
            return

    httpd = ThreadingHTTPServer((host, int(port)), Handler)
    url = f"http://{host}:{int(port)}"
    print(f"[web] started: {url}")
    if not no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            state.auto_stop_now(persist=False)
        except Exception:
            pass
        httpd.server_close()
