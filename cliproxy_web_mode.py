#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import os
import secrets
import struct
import threading
import time
import webbrowser
from datetime import datetime
from urllib.parse import parse_qs, urlsplit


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
DELETE_HISTORY_SCHEMA_VERSION = 1
DELETE_HISTORY_MAX_EVENTS = 2000
DELETE_HISTORY_LOCK = threading.RLock()
REVIEW_401_LOCK = threading.RLock()
DELETE_SOURCE_LABELS = {
    "manual_delete": "手动删除",
    "auto_401_delete": "自动401删除",
    "auto_401_close": "自动401停用",
    "auto_quota_delete": "自动额度删除",
}
REVIEW_401_REASON_LABELS = {
    "credential_issue": "凭证失效",
    "deactivated": "账号停用",
    "other_401": "其他401",
    "unknown": "未分类",
}
AUTO_QUOTA_RESET_GRACE_SECONDS = 60
AUTO_QUOTA_RESET_RETRY_SECONDS = 600
AUTO_WAIT_STEP_SECONDS = 10


def _now_ts():
    return int(time.time())


def _normalize_401_reason_kind(value):
    raw = str(value or "").strip().lower()
    if raw in REVIEW_401_REASON_LABELS:
        return raw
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
                    "disabled": bool(item.get("disabled", True)),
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
                by_key[key] = {
                    "key": key,
                    "panel_id": panel_id,
                    "panel_name": str(item.get("panel_name") or prev.get("panel_name") or panel_id).strip(),
                    "name": name,
                    "account": str(item.get("account") or prev.get("account") or "").strip(),
                    "source": str(item.get("source") or prev.get("source") or "auto_401_close").strip(),
                    "reason_kind": reason_kind,
                    "reason_label": str(item.get("reason_label") or prev.get("reason_label") or REVIEW_401_REASON_LABELS.get(reason_kind, "未分类")).strip(),
                    "reason_code": str(item.get("reason_code") or prev.get("reason_code") or "").strip(),
                    "reason_message": str(item.get("reason_message") or prev.get("reason_message") or "").strip(),
                    "first_seen_at": _i(prev.get("first_seen_at"), now_ts, 0, 10 ** 10) or now_ts,
                    "last_seen_at": _i(item.get("last_seen_at"), now_ts, 0, 10 ** 10) or now_ts,
                    "last_status_code": _i(item.get("last_status_code"), _i(prev.get("last_status_code"), 0, 0, 999), 0, 999),
                    "disabled": bool(item.get("disabled", True)),
                }
            payload["entries"] = sorted(by_key.values(), key=lambda x: (int(x.get("last_seen_at") or 0), str(x.get("key") or "")), reverse=True)
            _write_review_401_unlocked(path, payload)
    except Exception as e:
        print(f"[cliproxy-web] 401核查名单写入失败: {e}", flush=True)


def _empty_delete_bucket(panel_id="", panel_name=""):
    return {
        "panel_id": str(panel_id or ""),
        "panel_name": str(panel_name or ""),
        "last_24h": 0,
        "last_7d": 0,
        "total": 0,
        "review_count": 0,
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
    bucket["review_count"] = int(bucket.get("review_count") or 0) + 1
    bucket["total"] = int(bucket.get("total") or 0) + 1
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
        if source not in ("auto_401_delete", "auto_401_close"):
            continue
        public_event = _public_delete_event(event)
        if not public_event:
            continue
        if source == "auto_401_delete":
            _merge_delete_bucket(global_bucket, public_event, now_ts)
        else:
            _merge_last_401_event(global_bucket, public_event)
        panel_id = str(public_event.get("panel_id") or "").strip()
        if panel_id:
            bucket = panels.setdefault(panel_id, {**_empty_delete_bucket(panel_id, public_event.get("panel_name") or panel_id), "review_count": 0})
            if not bucket.get("panel_name") and public_event.get("panel_name"):
                bucket["panel_name"] = public_event["panel_name"]
            if source == "auto_401_delete":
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
        self._quota_recovery_retry_after = {}
        _ensure_delete_history_file(self.delete_history_path)
        _ensure_review_401_file(self.review_401_path)
        self._load_standby()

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
                    "disabled": bool(row.get("disabled", True)),
                })
        _upsert_review_401_entries(self.review_401_path, entries)

    def _auto_quota_reset_enabled(self, rt=None):
        if rt is None:
            rt = self._runtime(False)
        return bool(rt.get("auto_recover_quota_reset"))

    def _cleanup_quota_recovery_retry_locked(self):
        valid = set()
        for row in self.rows:
            name = str(row.get("name") or "").strip()
            if not name or row.get("standby") or not row.get("disabled") or not row.get("invalid_quota"):
                continue
            try:
                reset_ts = float(row.get("reset_at") or 0)
            except Exception:
                reset_ts = 0
            if reset_ts > 0:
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
            if not name or row.get("standby") or not row.get("disabled") or not row.get("invalid_quota"):
                continue
            try:
                reset_ts = float(row.get("reset_at") or 0)
            except Exception:
                reset_ts = 0
            if reset_ts <= 0:
                continue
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
        with self.lock:
            plan = self._quota_reset_recovery_plan_locked(now_ts)
        plan["enabled"] = True
        return plan

    def quota_stats_snapshot(self, now_ts=None):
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
                if not row.get("disabled"):
                    continue
                pending_recovery += 1
                try:
                    reset_ts = int(float(row.get("reset_at") or 0))
                except Exception:
                    reset_ts = 0
                if reset_ts > 0:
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
        if not track or not candidates:
            return await self.ns["probe_accounts"](base_url, token, candidates, ua, chat_id, workers, timeout, retries, **kwargs)

        aiohttp = self.ns["aiohttp"]
        mgmt_headers = self.ns["mgmt_headers"]
        safe_json_text = self.ns["safe_json_text"]
        build_probe_payload = self.ns["build_probe_payload"]
        classify_401_response = self.ns["classify_401_response"]
        extract_chatgpt_account_id = self.ns["extract_chatgpt_account_id"]
        get_item_type = self.ns["get_item_type"]

        refreshed_by_auth_index = kwargs.get("refreshed_by_auth_index") or {}
        refresh_candidates = kwargs.get("refresh_candidates", True)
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
                            result["invalid_401"] = (sc == 401)
                            if result["invalid_401"]:
                                reason = classify_401_response(data)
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
        return out

    async def _quota_with_progress(self, base_url, token, candidates, ua, chat_id, workers, timeout, retries, weekly, primary, track=False, **kwargs):
        if not track or not candidates:
            return await self.ns["check_quota_accounts"](base_url, token, candidates, ua, chat_id, workers, timeout, retries, weekly, primary, **kwargs)
        results = await self.ns["check_quota_accounts"](base_url, token, candidates, ua, chat_id, workers, timeout, retries, weekly, primary, **kwargs)
        for r in results:
            ok = not r.get("invalid_quota") and not r.get("error")
            if r.get("invalid_quota"):
                self._progress_inc_extra("invalid_quota")
            self._progress_tick(r.get("name"), ok, r.get("error") or "")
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
        auto_401_raw = str(c.get("auto_action_401") or c.get("auto_401_action") or "").strip().lower()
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
            "auto_401": "close" if auto_401_raw in ("close", "disable", "停用", "关闭") else ("mark" if auto_401_raw in ("mark", "only_mark", "仅标记") else "delete"),
            "auto_quota": "delete" if auto_quota_raw in ("delete", "del", "remove", "删除") else ("mark" if auto_quota_raw in ("mark", "only_mark", "仅标记") else "close"),
            "auto_fill": _b(auto_fill),
            "auto_target": _i(c.get("auto_keep_active_count"), 0, 0, 99999),
            "auto_recover_quota_reset": _b(auto_recover_quota_reset),
        }

    def _save(self):
        self.ns["write_json_file"](self.config_path, self.conf)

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
                a401 = str(self.conf.get("auto_401_action") or "").strip().lower()
                self.conf["auto_action_401"] = "停用" if a401 in ("close", "disable", "停用", "关闭") else ("仅标记" if a401 in ("mark", "only_mark", "仅标记") else "删除")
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
        if a.get("invalid_quota"):
            return "invalid_quota"
        s = str(a.get("status") or "unknown").lower()
        return "active" if s in ("active", "error") or a.get("stream_error_active") else "unknown"

    def _bucket_text(self, k):
        return {"invalid_401": "401无效", "standby": "备用", "closed": "已关闭", "invalid_quota": "额度耗尽", "active": "活跃", "unknown": "未知"}.get(k, k)

    def _usage(self, a):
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

    def _live_counts(self):
        """Return current row-level counts for embedding in progress extra."""
        with self.lock:
            inv401 = len([x for x in self.rows if x.get("invalid_401")])
            invq = len([x for x in self.rows if x.get("invalid_quota")])
            active = len([x for x in self.rows if self._bucket(x) == "active"])
            closed = len([x for x in self.rows if self._bucket(x) == "closed"])
        return {"live_401": inv401, "live_quota": invq, "live_active": active, "live_closed": closed}

    def snapshot(self):
        with self.lock:
            rows = []
            sm = {"total": len(self.rows), "active": 0, "unknown": 0, "closed": 0, "standby": 0, "invalid_401": 0, "invalid_quota": 0}
            for a in self.rows:
                k = self._bucket(a)
                if k in sm:
                    sm[k] += 1
                rows.append({"name": a.get("name") or "", "account": a.get("account") or "", "status_key": k,
                              "status": self._bucket_text(k), "usage": self._usage(a),
                              "error": (a.get("check_error") or "")[:240],
                              "disabled": bool(a.get("disabled")), "standby": bool(a.get("standby")),
                              "invalid_401_kind": str(a.get("invalid_401_kind") or ""),
                              "invalid_401_label": str(a.get("invalid_401_label") or "")})
            cfg = self._runtime(False)
            pub = {"base_url": cfg["base"], "token": cfg["token"], "target_type": cfg["target_type"],
                   "provider": cfg["provider"], "workers": cfg["workers"], "quota_workers": cfg["quota_workers"],
                   "delete_workers": cfg["delete_workers"], "close_workers": cfg["close_workers"],
                   "enable_workers": cfg["enable_workers"], "timeout": cfg["timeout"], "retries": cfg["retries"],
                   "weekly_quota_threshold": cfg["weekly"], "primary_quota_threshold": cfg["primary"],
                   "chatgpt_account_id": cfg["chat_id"], "auto_check_interval_minutes": cfg["auto_intv"],
                   "auto_401_action": cfg["auto_401"], "auto_quota_action": cfg["auto_quota"],
                   "auto_allow_closed_scan": cfg["auto_fill"], "auto_keep_active_count": cfg["auto_target"],
                   "auto_recover_quota_reset": cfg["auto_recover_quota_reset"]}
            return {"rows": rows, "summary": sm,
                    "auto": {"running": self.auto_running, "status": self.auto_status, "last_summary": dict(self.auto_last or {})},
                    "config": pub}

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
            with self.lock:
                old = {x.get("name"): x for x in self.rows if x.get("name")}
                self._refresh_standby_for_files_locked(files)
                out = []
                for raw in files:
                    n = str(raw.get("name") or "").strip()
                    if not n:
                        continue
                    o = old.get(n) or {}
                    st = str(raw.get("status") or o.get("status") or "unknown")
                    out.append({"name": n, "account": raw.get("account") or raw.get("email") or "",
                                "auth_index": raw.get("auth_index"), "provider": raw.get("provider") or "",
                                "type": str(self.ns["get_item_type"](raw) or ""), "status": st,
                                "disabled": bool(raw.get("disabled")),
                                "stream_error_active": self.ns["_is_stream_error_active"](st, raw.get("status_message") or ""),
                                "standby": n in self.standby,
                                "invalid_401": bool(o.get("invalid_401")), "invalid_quota": bool(o.get("invalid_quota")),
                                "invalid_401_kind": str(o.get("invalid_401_kind") or ""),
                                "invalid_401_label": str(o.get("invalid_401_label") or ""),
                                "invalid_401_code": str(o.get("invalid_401_code") or ""),
                                "invalid_401_message": str(o.get("invalid_401_message") or ""),
                                "used_percent": o.get("used_percent"), "primary_used_percent": o.get("primary_used_percent"),
                                "individual_used_percent": o.get("individual_used_percent"), "reset_at": o.get("reset_at"),
                                "quota_source": o.get("quota_source"), "check_error": o.get("check_error") or "", "raw": raw})
                self.rows = sorted(out, key=lambda x: (x.get("name") or "").lower())
                self._cleanup_quota_recovery_retry_locked()
                self._cleanup_quota_recovery_retry_locked()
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
        if not probe_result or not quota_result:
            return False
        if probe_result.get("status_code") != 200 or probe_result.get("invalid_401") or probe_result.get("error"):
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

        refreshed = {}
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
            probe = asyncio.run(self.ns["probe_accounts"](rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                                                           rt["workers"], rt["timeout"], rt["retries"],
                                                           refresh_candidates=False, refreshed_by_auth_index=refreshed))
            quota = asyncio.run(self.ns["check_quota_accounts"](rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                                                                 rt["quota_workers"], rt["timeout"], rt["retries"],
                                                                 rt["weekly"], rt["primary"],
                                                                 refresh_candidates=False, refreshed_by_auth_index=refreshed))
            scanned += len(chunk)
            self._apply_probe(probe)
            self._apply_quota(quota)

            p_by, q_by = {}, {}
            for r in probe:
                k = str(r.get("auth_index") or "")
                n = str(r.get("name") or "")
                if k: p_by[f"ai:{k}"] = r
                if n: p_by[f"name:{n}"] = r
                if r.get("invalid_401") and n: invalid_401.add(n)
                if r.get("error"): errors.append(f"{n}: {r.get('error')}")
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
                q = q_by.get(key) or q_by.get(f"name:{name}")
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
        with self.lock:
            by_ai = {x.get("auth_index"): x for x in self.rows if x.get("auth_index")}
            by_n = {x.get("name"): x for x in self.rows if x.get("name")}
            for r in results:
                a = by_ai.get(r.get("auth_index")) or by_n.get(r.get("name"))
                if not a:
                    continue
                sc = r.get("status_code")
                a["invalid_401"] = bool(r.get("invalid_401"))
                a["invalid_401_kind"] = str(r.get("invalid_401_kind") or "")
                a["invalid_401_label"] = str(r.get("invalid_401_label") or "")
                a["invalid_401_code"] = str(r.get("invalid_401_code") or "")
                a["invalid_401_message"] = str(r.get("invalid_401_message") or "")
                if a["invalid_401"]:
                    detail = a["invalid_401_message"] or a["invalid_401_code"]
                    a["check_error"] = f"{a['invalid_401_label']}: {detail}" if detail else (a["invalid_401_label"] or "401无效")
                else:
                    a["check_error"] = r.get("error") or ""
                if sc == 200:
                    a["status"] = "active"
                elif sc in (401, 429, 403, 500):
                    a["status"] = "error"

    def _apply_quota(self, results):
        with self.lock:
            by_ai = {x.get("auth_index"): x for x in self.rows if x.get("auth_index")}
            by_n = {x.get("name"): x for x in self.rows if x.get("name")}
            for r in results:
                a = by_ai.get(r.get("auth_index")) or by_n.get(r.get("name"))
                if not a:
                    continue
                a["invalid_quota"] = bool(r.get("invalid_quota"))
                a["used_percent"] = r.get("used_percent")
                a["primary_used_percent"] = r.get("primary_used_percent")
                a["individual_used_percent"] = r.get("individual_used_percent")
                a["reset_at"] = r.get("reset_at")
                a["quota_source"] = r.get("quota_source")
                if r.get("error"):
                    a["check_error"] = r.get("error")
            self._cleanup_quota_recovery_retry_locked()

    def check401(self, names=None):
        if not self.rows:
            self.refresh()
        rt = self._runtime(True)
        c = self._cands(names, include_closed=False)
        if not c:
            return {"checked": 0, "invalid_401": 0}
        self._progress_start("check_401", len(c), label="检测401无效", extra={"invalid_401": 0, **self._live_counts()})
        try:
            ret = asyncio.run(self._probe_with_progress(rt["base"], rt["token"], c, rt["ua"], rt["chat_id"],
                                                         rt["workers"], rt["timeout"], rt["retries"], track=True))
            self._apply_probe(ret)
            self._progress_set_extra(**self._live_counts())
            bad = [x for x in ret if x.get("invalid_401")]
            self.ns["write_json_file"](self._out_path(self.conf.get("output") or self.ns["DEFAULT_OUTPUT"]), bad)
            self._progress_finish(f"401检测完成: 检测={len(ret)} 无效={len(bad)}")
            return {"checked": len(ret), "invalid_401": len(bad)}
        except Exception as e:
            self._progress_finish(f"401检测失败: {e}")
            raise

    def check_quota(self, names=None):
        if not self.rows:
            self.refresh()
        rt = self._runtime(True)
        c = self._cands(names, include_closed=False)
        if not c:
            return {"checked": 0, "invalid_quota": 0}
        self._progress_start("check_quota", len(c), label="检测额度", extra={"invalid_quota": 0, **self._live_counts()})
        try:
            ret = asyncio.run(self._quota_with_progress(rt["base"], rt["token"], c, rt["ua"], rt["chat_id"],
                                                         rt["quota_workers"], rt["timeout"], rt["retries"],
                                                         rt["weekly"], rt["primary"], track=True))
            self._apply_quota(ret)
            self._progress_set_extra(**self._live_counts())
            bad = [x for x in ret if x.get("invalid_quota")]
            self.ns["write_json_file"](self._out_path(self.conf.get("quota_output") or self.ns["DEFAULT_QUOTA_OUTPUT"]), bad)
            self._progress_finish(f"额度检测完成: 检测={len(ret)} 异常={len(bad)}")
            return {"checked": len(ret), "invalid_quota": len(bad)}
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

        total_work = len(c) * 2
        self._progress_start("check_all", total_work, label="联合检测(401+额度)",
                              phase="401检测", phase_index=1, phase_total=2,
                              extra={"invalid_401": 0, "invalid_quota": 0, **self._live_counts()})
        try:
            refreshed = {}
            try:
                for it in self.ns["refresh_quota_source"](rt["base"], rt["token"], rt["timeout"]):
                    if it.get("auth_index"):
                        refreshed[it["auth_index"]] = it
            except Exception:
                pass

            chunk_size = max(1, min(len(c), max(1, max(rt["workers"], rt["quota_workers"]))))
            all_probe, all_quota = [], []
            for i in range(0, len(c), chunk_size):
                chunk = c[i:i + chunk_size]
                self._progress_update_phase("401检测", 1, 2)
                p = asyncio.run(self._probe_with_progress(rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                                                           rt["workers"], rt["timeout"], rt["retries"], track=True,
                                                           refresh_candidates=False, refreshed_by_auth_index=refreshed))
                self._progress_update_phase("额度检测", 2, 2)
                q = asyncio.run(self._quota_with_progress(rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                                                           rt["quota_workers"], rt["timeout"], rt["retries"],
                                                           rt["weekly"], rt["primary"], track=True,
                                                           refresh_candidates=False, refreshed_by_auth_index=refreshed))
                all_probe.extend(p)
                all_quota.extend(q)
                self._apply_probe(p)
                self._apply_quota(q)
                self._progress_set_extra(**self._live_counts())

            bad401 = [x for x in all_probe if x.get("invalid_401")]
            badq = [x for x in all_quota if x.get("invalid_quota")]
            self.ns["write_json_file"](self._out_path(self.conf.get("output") or self.ns["DEFAULT_OUTPUT"]), bad401)
            self.ns["write_json_file"](self._out_path(self.conf.get("quota_output") or self.ns["DEFAULT_QUOTA_OUTPUT"]), badq)
            self._progress_finish(f"联合检测完成: 检测={len(c)} 401={len(bad401)} 额度={len(badq)}")
            return {"checked": len(c), "invalid_401": len(bad401), "invalid_quota": len(badq)}
        except Exception as e:
            self._progress_finish(f"联合检测失败: {e}")
            raise

    def close(self, names, track_progress=False):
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
        if track_progress:
            self._progress_finish(f"关闭完成: 成功={len(ok)} 失败={len(n) - len(ok)}")
        self._log(f"关闭账号: selected={len(n)} success={len(ok)} failed={len(n) - len(ok)} names={self._names_preview(ok_names)}")
        return {"selected": len(n), "success": len(ok), "failed": len(n) - len(ok), "ok_names": ok_names}

    def recover(self, names, drop_standby=False):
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
            if drop_standby and ok:
                for name in ok:
                    self.standby.discard(name)
                for a in self.rows:
                    if a.get("name") in ok:
                        a["standby"] = False
            self._clear_quota_recovery_retry_locked(ok)
            self._cleanup_quota_recovery_retry_locked()
        if drop_standby and ok:
            self._save_standby()
        ok_names = sorted(x for x in ok if x)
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
                enabled_set = set(self.recover(recoverable_names, drop_standby=True).get("ok_names") or [])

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
                enabled_set = set(self.recover(names_to_enable, drop_standby=True).get("ok_names") or [])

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
            result = self.recover_closed_accounts(due_names)
        except Exception:
            with self.lock:
                self._set_quota_recovery_retry_locked(due_names, _now_ts() + AUTO_QUOTA_RESET_RETRY_SECONDS)
            raise

        due_set = set(due_names)
        retry_names = []
        with self.lock:
            for row in self.rows:
                name = str(row.get("name") or "").strip()
                if name in due_set and row.get("disabled") and row.get("invalid_quota") and not row.get("standby"):
                    retry_names.append(name)
            self._clear_quota_recovery_retry_locked(due_set - set(retry_names))
            self._set_quota_recovery_retry_locked(retry_names, _now_ts() + AUTO_QUOTA_RESET_RETRY_SECONDS)
            self._cleanup_quota_recovery_retry_locked()

        summary = {
            "enabled": True,
            "due": len(due_names),
            "candidates": int(result.get("candidates") or 0),
            "scanned": int(result.get("scanned") or 0),
            "recoverable": int(result.get("recoverable") or 0),
            "enabled_count": int(result.get("enabled") or 0),
            "to_standby": int(result.get("to_standby") or 0),
            "skipped_by_target": int(result.get("skipped_by_target") or 0),
            "retry_deferred": len(retry_names),
            "error_count": int(result.get("error_count") or 0),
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
            self._record_delete_event("manual_delete", len(ok))
            self._progress_finish(f"删除完成: 成功={len(ok)} 失败={len(n) - len(ok)}")
            self._log(f"删除账号: selected={len(n)} success={len(ok)} failed={len(n) - len(ok)}")
            return {"selected": len(n), "success": len(ok), "failed": len(n) - len(ok)}
        except Exception as e:
            self._progress_finish(f"删除失败: {e}")
            raise

    # ── auto patrol ──────────────────────────────────────────────

    def _auto_once(self):
        rt = self._runtime(True)

        # 启动总进度：估算各阶段工作量
        c = self._cands(None, include_closed=False)
        est_total = len(c) * 2 + 10  # 401+额度+后续处理
        self._progress_start("auto_patrol", est_total, label="自动巡检",
                              phase="联合检测", phase_index=1, phase_total=4,
                              extra={"invalid_401": 0, "invalid_quota": 0,
                                     "handled_401": 0, "handled_quota": 0,
                                     "refill_enabled": 0, **self._live_counts()})

        try:
            # Phase 1: 联合检测
            self._progress_update_phase("联合检测(401+额度)", 1, 4)
            self._progress_update_message("正在执行联合检测...")
            s = self._check_all_for_auto(None, rt)

            with self.lock:
                bad401 = [x.get("name") for x in self.rows if x.get("invalid_401") and not x.get("disabled")]
                badq = [x.get("name") for x in self.rows if x.get("invalid_quota")]
            self._progress_set_extra(**self._live_counts(), invalid_401=len(bad401), invalid_quota=len(badq))

            # Phase 2: 处理异常账号
            self._progress_update_phase("处理异常账号", 2, 4)
            h401 = hq = 0
            if rt["auto_401"] == "delete" and bad401:
                self._progress_update_message(f"正在删除 {len(bad401)} 个401账号...")
                h401 = self._delete_silent(bad401, rt, source="auto_401_delete")
            elif rt["auto_401"] == "close" and bad401:
                self._progress_update_message(f"正在停用 {len(bad401)} 个401账号，并加入核查名单...")
                h401 = self._close_silent(bad401, rt, source="auto_401_close")
            if rt["auto_quota"] == "close" and badq:
                self._progress_update_message(f"正在关闭 {len(badq)} 个额度耗尽账号...")
                hq = self._close_silent(badq, rt)
            elif rt["auto_quota"] == "delete" and badq:
                self._progress_update_message(f"正在删除 {len(badq)} 个额度耗尽账号...")
                hq = self._delete_silent(badq, rt, source="auto_quota_delete")
            self._progress_set_extra(handled_401=h401, handled_quota=hq, **self._live_counts())

            # Phase 3: 活跃目标溢出处理
            self._progress_update_phase("活跃目标平衡", 3, 4)
            target = int(rt.get("auto_target") or 0)
            overflow_total = overflow_closed = 0
            if target > 0:
                with self.lock:
                    active_names = [x.get("name") for x in self.rows if self._bucket(x) == "active" and x.get("name")]
                if len(active_names) > target:
                    overflow_names = active_names[target:]
                    overflow_total = len(overflow_names)
                    self._progress_update_message(f"正在转备用 {overflow_total} 个溢出账号...")
                    close_ret = self.close(overflow_names)
                    closed_names = close_ret.get("ok_names") or []
                    overflow_closed = len(closed_names)
                    if closed_names:
                        self.add_standby(closed_names)
            self._progress_set_extra(**self._live_counts())

            # Phase 4: 缺口补位
            self._progress_update_phase("缺口补位", 4, 4)
            refill_need = standby_scanned = standby_recoverable = standby_enabled = 0
            closed_scanned = closed_recoverable = closed_enabled = closed_overflow_to_standby = 0
            refill_errors = []
            if target > 0:
                with self.lock:
                    active_after_overflow = len([x for x in self.rows if self._bucket(x) == "active"])
                refill_need = max(0, target - active_after_overflow)
                if refill_need > 0:
                    self._progress_update_message(f"需要补位 {refill_need} 个账号，正在扫描备用池...")
                    files = self.ns["fetch_auth_files"](rt["base"], rt["token"], rt["timeout"])
                    with self.lock:
                        self._refresh_standby_for_files_locked(files)

                    standby_candidates = self._collect_standby_candidates(files, rt)
                    standby_scan = self._scan_for_recovery(rt, standby_candidates, need_count=refill_need)
                    standby_scanned = int(standby_scan.get("scanned") or 0)
                    standby_recoverable = len(standby_scan.get("recoverable") or [])
                    refill_errors.extend(standby_scan.get("errors") or [])
                    picked = list(standby_scan.get("recoverable") or [])

                    remaining = max(0, refill_need - len(picked))
                    if remaining > 0 and rt.get("auto_fill"):
                        self._progress_update_message(f"备用池不足，正在扫描已关闭账号...")
                        closed_candidates = self._collect_closed_candidates(files, rt, exclude_names=picked)
                        closed_scan = self._scan_for_recovery(rt, closed_candidates, need_count=remaining)
                        closed_scanned = int(closed_scan.get("scanned") or 0)
                        closed_recoverable = len(closed_scan.get("recoverable") or [])
                        refill_errors.extend(closed_scan.get("errors") or [])
                        picked.extend(closed_scan.get("recoverable") or [])

                        overflow_set = set(closed_scan.get("recoverable_all") or []) - set(closed_scan.get("recoverable") or [])
                        if overflow_set:
                            self.add_standby(sorted(overflow_set))
                            closed_overflow_to_standby = len(overflow_set)

                    if picked:
                        self._progress_update_message(f"正在开启 {len(picked)} 个补位账号...")
                        enable_ret = self.recover(picked, drop_standby=True)
                        enabled_names = set(enable_ret.get("ok_names") or [])
                        standby_enabled = len([x for x in enabled_names if x in set(standby_scan.get("recoverable") or [])])
                        closed_enabled = len(enabled_names) - standby_enabled
                        self._progress_set_extra(refill_enabled=standby_enabled + closed_enabled)

            self._progress_set_extra(**self._live_counts())

            result = {
                "scan": s, "handled_401": h401, "handled_quota": hq,
                "target_active": target, "overflow_total": overflow_total, "overflow_closed": overflow_closed,
                "refill_need": refill_need,
                "standby_scanned": standby_scanned, "standby_recoverable": standby_recoverable, "standby_enabled": standby_enabled,
                "closed_scanned": closed_scanned, "closed_recoverable": closed_recoverable, "closed_enabled": closed_enabled,
                "closed_overflow_to_standby": closed_overflow_to_standby,
                "refill_error_count": len(refill_errors),
            }
            self._progress_finish(
                f"自动巡检完成: 检测={s.get('checked', 0)} 401={s.get('invalid_401', 0)} 额度={s.get('invalid_quota', 0)} "
                f"处理401={h401} 处理额度={hq} 补位={standby_enabled + closed_enabled}")
            self._log(
                "自动巡检完成: "
                f"checked={s.get('checked', 0)} bad401={s.get('invalid_401', 0)} bad_quota={s.get('invalid_quota', 0)} "
                f"handled401={h401} handled_quota={hq} "
                f"refill_need={refill_need} standby_enabled={standby_enabled} closed_enabled={closed_enabled} | "
                + self._status_summary_text()
            )
            return result
        except Exception as e:
            self._progress_finish(f"自动巡检失败: {e}")
            raise

    def _check_all_for_auto(self, names, rt):
        """联合检测内部版本，复用进度追踪（不重新创建进度条）。"""
        if not self.rows:
            files = self.ns["fetch_auth_files"](rt["base"], rt["token"], rt["timeout"])
            with self.lock:
                old = {x.get("name"): x for x in self.rows if x.get("name")}
                self._refresh_standby_for_files_locked(files)
                out = []
                for raw in files:
                    n = str(raw.get("name") or "").strip()
                    if not n:
                        continue
                    o = old.get(n) or {}
                    st = str(raw.get("status") or o.get("status") or "unknown")
                    out.append({"name": n, "account": raw.get("account") or raw.get("email") or "",
                                "auth_index": raw.get("auth_index"), "provider": raw.get("provider") or "",
                                "type": str(self.ns["get_item_type"](raw) or ""), "status": st,
                                "disabled": bool(raw.get("disabled")),
                                "stream_error_active": self.ns["_is_stream_error_active"](st, raw.get("status_message") or ""),
                                "standby": n in self.standby,
                                "invalid_401": bool(o.get("invalid_401")), "invalid_quota": bool(o.get("invalid_quota")),
                                "invalid_401_kind": str(o.get("invalid_401_kind") or ""),
                                "invalid_401_label": str(o.get("invalid_401_label") or ""),
                                "invalid_401_code": str(o.get("invalid_401_code") or ""),
                                "invalid_401_message": str(o.get("invalid_401_message") or ""),
                                "used_percent": o.get("used_percent"), "primary_used_percent": o.get("primary_used_percent"),
                                "individual_used_percent": o.get("individual_used_percent"), "reset_at": o.get("reset_at"),
                                "quota_source": o.get("quota_source"), "check_error": o.get("check_error") or "", "raw": raw})
                self.rows = sorted(out, key=lambda x: (x.get("name") or "").lower())

        c = self._cands(names, include_closed=False)
        if not c:
            return {"checked": 0, "invalid_401": 0, "invalid_quota": 0}

        # 更新总数
        self._progress_update_total(len(c) * 2 + 10)

        refreshed = {}
        try:
            for it in self.ns["refresh_quota_source"](rt["base"], rt["token"], rt["timeout"]):
                if it.get("auth_index"):
                    refreshed[it["auth_index"]] = it
        except Exception:
            pass

        chunk_size = max(1, min(len(c), max(1, max(rt["workers"], rt["quota_workers"]))))
        all_probe, all_quota = [], []
        for i in range(0, len(c), chunk_size):
            chunk = c[i:i + chunk_size]

            self._progress_update_message(f"401检测中... ({i + len(chunk)}/{len(c)})")
            p = asyncio.run(self._probe_with_progress(rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                                                       rt["workers"], rt["timeout"], rt["retries"], track=True,
                                                       refresh_candidates=False, refreshed_by_auth_index=refreshed))

            self._progress_update_message(f"额度检测中... ({i + len(chunk)}/{len(c)})")
            q = asyncio.run(self._quota_with_progress(rt["base"], rt["token"], chunk, rt["ua"], rt["chat_id"],
                                                       rt["quota_workers"], rt["timeout"], rt["retries"],
                                                       rt["weekly"], rt["primary"], track=True,
                                                       refresh_candidates=False, refreshed_by_auth_index=refreshed))
            all_probe.extend(p)
            all_quota.extend(q)
            self._apply_probe(p)
            self._apply_quota(q)
            self._progress_set_extra(**self._live_counts())

        bad401 = [x for x in all_probe if x.get("invalid_401")]
        badq = [x for x in all_quota if x.get("invalid_quota")]
        self.ns["write_json_file"](self._out_path(self.conf.get("output") or self.ns["DEFAULT_OUTPUT"]), bad401)
        self.ns["write_json_file"](self._out_path(self.conf.get("quota_output") or self.ns["DEFAULT_QUOTA_OUTPUT"]), badq)
        return {"checked": len(c), "invalid_401": len(bad401), "invalid_quota": len(badq)}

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
        if source:
            self._record_delete_event(source, len(ok))
        if source == "auto_401_close" and ok:
            self._record_401_review_entries(sorted(ok), source=source, status_code=401)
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
        self._auto_next_run = {}
        self._auto_last_run_at = {}
        self.delete_history_path = _delete_history_path(config_path)
        _ensure_delete_history_file(self.delete_history_path)
        with self.lock:
            self._normalize_conf_locked()
            self._sync_children_locked()

    def _save(self):
        self.ns["write_json_file"](self.config_path, self.conf)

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
        if "auto_401_action" in cleaned:
            a401 = str(cleaned.get("auto_401_action") or "").strip().lower()
            cleaned["auto_action_401"] = "停用" if a401 in ("close", "disable", "停用", "关闭") else ("仅标记" if a401 in ("mark", "only_mark", "仅标记") else "删除")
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
        if "auto_401_action" in self.conf:
            a401 = str(self.conf.get("auto_401_action") or "").strip().lower()
            self.conf["auto_action_401"] = "停用" if a401 in ("close", "disable", "停用", "关闭") else ("仅标记" if a401 in ("mark", "only_mark", "仅标记") else "删除")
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

    def update_conf(self, data):
        if not isinstance(data, dict):
            return
        with self.lock:
            self.conf.update(data)
            self._normalize_conf_locked()
            self._sync_children_locked()
            self._recompute_auto_schedule_locked()
        self._save()

    def _recompute_auto_schedule_locked(self, now_ts=None):
        now_ts = float(now_ts or time.time())
        valid_ids = set(self.panel_order)
        self._auto_next_run = {pid: ts for pid, ts in self._auto_next_run.items() if pid in valid_ids}
        self._auto_last_run_at = {pid: ts for pid, ts in self._auto_last_run_at.items() if pid in valid_ids}
        if not self.auto_running:
            return
        for pid in self.panel_order:
            panel = self.panel_defs.get(pid) or {}
            if panel.get("enabled") is False:
                self._auto_next_run.pop(pid, None)
                continue
            state = self.states.get(pid)
            if state is None:
                continue
            try:
                interval_seconds = max(1, int(state._runtime(False)["auto_intv"])) * 60
            except Exception:
                interval_seconds = 1800
            last_run = float(self._auto_last_run_at.get(pid) or 0)
            if last_run > 0:
                self._auto_next_run[pid] = max(now_ts, last_run + interval_seconds)
            else:
                self._auto_next_run[pid] = max(now_ts, float(self._auto_next_run.get(pid) or now_ts))

    def auto_schedule_snapshot(self):
        with self.lock:
            running = bool(self.auto_running)
            panel_defs = {str(pid): dict(panel or {}) for pid, panel in self.panel_defs.items()}
            next_run = {str(pid): int(float(ts)) for pid, ts in self._auto_next_run.items() if float(ts) > 0}
            last_run = {str(pid): int(float(ts)) for pid, ts in self._auto_last_run_at.items() if float(ts) > 0}
        panels = {}
        for pid, panel in panel_defs.items():
            panels[pid] = {
                "panel_id": pid,
                "panel_name": str(panel.get("name") or pid),
                "next_run_at": int(next_run.get(pid) or 0),
                "last_run_at": int(last_run.get(pid) or 0),
                "enabled": panel.get("enabled") is not False,
            }
        return {"running": running, "panels": panels}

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
        a401 = str(cfg.get("auto_action_401") or "删除").strip().lower()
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
            "auto_401_action": "close" if a401 in ("close", "disable", "停用", "关闭") else ("mark" if a401 in ("mark", "only_mark", "仅标记") else "delete"),
            "auto_quota_action": "delete" if aq in ("delete", "del", "remove", "删除") else ("mark" if aq in ("mark", "only_mark", "仅标记") else "close"),
            "auto_allow_closed_scan": bool(cfg.get("auto_allow_scan_closed", False)),
            "auto_keep_active_count": _i(cfg.get("auto_keep_active_count"), 0, 0, 99999),
            "auto_recover_quota_reset": bool(cfg.get("auto_recover_quota_reset", False)),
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
        panel_states = []
        for _, _, pid, panel, state in self._ordered_panels():
            panel_states.append((pid, str(panel.get("name") or pid), state.quota_stats_snapshot(now_ts)))
        return _collect_quota_stats(panel_states, now_ts=now_ts)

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
            "auto": {"running": self.auto_running, "status": self.auto_status, "last_summary": dict(self.auto_last or {})},
            "auto_schedule": self.auto_schedule_snapshot(),
            "config": self._public_config(),
            "deletion_stats": self.delete_stats_snapshot(),
            "quota_stats": self.quota_stats_snapshot(),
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
            return {"checked": 0, "invalid_quota": 0}
        checked = invalid = 0
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.check_quota(names)
                checked += int(result.get("checked") or 0)
                invalid += int(result.get("invalid_quota") or 0)
        finally:
            self._clear_active_panel()
        return {"checked": checked, "invalid_quota": invalid}

    def check_all(self, selected_rows=None, panel_id=None):
        panels = self._select_target_panels(self._group_selected(selected_rows), allow_all=True, panel_id=panel_id)
        if not panels:
            return {"checked": 0, "invalid_401": 0, "invalid_quota": 0}
        checked = invalid_401 = invalid_quota = 0
        try:
            for idx, total, pid, panel, state, names in panels:
                self._set_active_panel(pid, idx, total)
                result = state.check_all(names)
                checked += int(result.get("checked") or 0)
                invalid_401 += int(result.get("invalid_401") or 0)
                invalid_quota += int(result.get("invalid_quota") or 0)
        finally:
            self._clear_active_panel()
        return {"checked": checked, "invalid_401": invalid_401, "invalid_quota": invalid_quota}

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

    def auto_start(self):
        panels = self._ordered_panels(only_enabled=True)
        if not panels:
            raise RuntimeError("请至少配置一个可用的 CPA 面板")
        with self.lock:
            if self.auto_running:
                return {"started": False}
            self.auto_running = True
            self.auto_status = "运行中"
            self.auto_last = {}
            self._auto_last_run_at = {}
            self._auto_next_run = {pid: time.time() for _, _, pid, _, _ in panels}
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
                    next_run = dict(self._auto_next_run)
                due = [(idx, total, pid, panel, state) for idx, total, pid, panel, state in current_panels if next_run.get(pid, now) <= now]
                if due:
                    cycle_results = []
                    for idx, total, pid, panel, state in due:
                        if self.auto_stop.is_set():
                            break
                        self._set_active_panel(pid, idx, total)
                        try:
                            result = state._auto_once()
                            cycle_results.append({"panel_id": pid, "panel_name": panel.get("name") or pid, "ok": True, "summary": result})
                            with self.lock:
                                self.auto_status = "运行中"
                                self._auto_last_run_at[pid] = time.time()
                        except Exception as e:
                            cycle_results.append({"panel_id": pid, "panel_name": panel.get("name") or pid, "ok": False, "error": str(e)})
                            with self.lock:
                                self.auto_status = f"部分异常: {panel.get('name') or pid}: {e}"
                                self._auto_last_run_at[pid] = time.time()
                        finally:
                            try:
                                interval_minutes = max(1, state._runtime(False)["auto_intv"])
                            except Exception:
                                interval_minutes = 30
                            with self.lock:
                                self._auto_next_run[pid] = time.time() + interval_minutes * 60
                    with self.lock:
                        self.auto_last = {"trigger": "auto_patrol", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                recovery_due = []
                next_recovery = []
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

                if recovery_due:
                    cycle_results = []
                    for idx, total, pid, panel, state, due_names in recovery_due:
                        if self.auto_stop.is_set():
                            break
                        self._set_active_panel(pid, idx, total)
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
                    with self.lock:
                        self.auto_last = {"trigger": "quota_reset_recovery", "panels": cycle_results, "updated_at": int(time.time())}
                    self._clear_active_panel()
                    continue

                with self.lock:
                    next_run = dict(self._auto_next_run)
                next_pid = min((pid for _, _, pid, _, _ in current_panels), key=lambda pid: next_run.get(pid, now + 30))
                next_panel = self.panel_defs.get(next_pid) or {}
                next_event_ts = float(next_run.get(next_pid, now + 30))
                next_message = f"下次巡检: {next_panel.get('name') or next_pid}，{{left}}秒后"
                next_extra = {"panel_name": next_panel.get("name") or next_pid}
                if next_recovery:
                    recovery_ts, _, _, recovery_pid, recovery_panel, _ = min(next_recovery, key=lambda item: item[0])
                    if recovery_ts < next_event_ts:
                        next_pid = recovery_pid
                        next_panel = recovery_panel
                        next_event_ts = float(recovery_ts)
                        next_message = f"下次额度恢复检查: {next_panel.get('name') or next_pid}，{{left}}秒后"
                        next_extra = {"panel_name": next_panel.get("name") or next_pid}

                left = max(1, int(next_event_ts - now))
                self._clear_active_panel()
                self._own_progress_start(
                    "auto_wait",
                    left,
                    label="自动巡检等待中",
                    message=next_message.format(left=left),
                    extra=next_extra,
                )
                waited = 0
                while waited < left and not self.auto_stop.is_set():
                    step = min(AUTO_WAIT_STEP_SECONDS, left - waited)
                    if self.auto_stop.wait(step):
                        break
                    waited += step
                    self._own_progress_update(done=waited, message=next_message.format(left=max(0, left - waited)), extra=next_extra)

            self._clear_active_panel()
            with self.lock:
                self.auto_running = False
                if self.auto_status == "运行中":
                    self.auto_status = "已停止"
                self._auto_next_run = {}
            self._own_progress_finish("自动巡检已停止")

        threading.Thread(target=worker, daemon=True).start()
        return {"started": True}

    def auto_stop_now(self):
        with self.lock:
            self.auto_running = False
            self.auto_status = "已停止"
            self._auto_next_run = {}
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
.table-wrap{margin:0 12px 12px;border:1px solid rgba(240,200,218,.9);background:rgba(255,255,255,.96);display:flex;flex-direction:column;min-height:320px;max-height:54vh;border-radius:18px;overflow:hidden;box-shadow:var(--shadow-soft)}.scroll{overflow:auto;flex:1}table{width:100%;border-collapse:collapse;table-layout:fixed}
thead th{position:sticky;top:0;background:linear-gradient(180deg,var(--thead),#ffeaf3);border-bottom:1px solid rgba(240,200,218,.9);padding:11px 8px;text-align:left;font-size:12px;letter-spacing:.06em;text-transform:uppercase;color:#875a72}
tbody td{border-bottom:1px solid #f8ddeb;padding:10px 8px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;background:rgba(255,255,255,.98)}tbody tr:hover td{background:#fff4fa}tbody tr.sel td{background:#ffe8f3}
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
@keyframes cardIn{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
@media (max-width:980px){.row{grid-template-columns:repeat(6,minmax(80px,1fr))}.s6,.s5,.s4,.s3,.s2{grid-column:span 6}.table-wrap{max-height:45vh}.delete-stats,.panel-manager,.hero-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:720px){.window{margin:10px;border-radius:18px;min-height:calc(100% - 20px)}.topline{padding:14px 14px 10px}.section{margin:0 8px 10px;padding:12px 12px 8px}.table-wrap{margin:0 8px 10px;border-radius:16px}.panel-manager,.delete-stats,.hero-grid{grid-template-columns:repeat(1,minmax(0,1fr))}#summaryLine{font-size:17px}}
</style></head><body>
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
<div class="topline"><div id="summaryLine">加载中...</div><div class="toolbar"><button class="btn" id="btnRefreshTop">刷新账号列表</button><button class="btn" id="btnHelp">使用说明</button><button class="btn danger" id="btnLogout">退出登录</button></div></div>
<div class="hero-strip"><div class="hero-grid" id="heroGrid"></div></div>
<div class="panelbar" id="panelBar"><div class="panelbar-title">当前 CPA 工作区</div><div class="paneltabs" id="panelTabs"></div><div class="note panelbar-note" id="panelScopeLine">手动操作默认只作用当前面板；自动巡检仍会按所有启用面板轮询。</div></div>
<div class="section">
<div class="title-row">
<div><div class="title">面板管理</div><div class="panel-manager-sub" id="panelManagerSummary">用卡片管理你的工作区，不再直接编辑 JSON。</div></div>
<div class="title-actions"><button class="btn soft" id="btnSaveConfig">保存当前设置</button><button class="btn soft" id="btnToggleSettings">展开高级设置</button><button class="btn" id="btnPanelAdd">新增面板</button></div>
</div>
<div class="panel-manager" id="panelManagerList"></div>
<div class="note" id="panelManagerHint">新增和编辑面板时只处理基础连接信息；详细并发、筛选和自动巡检策略可在“高级设置”里针对当前工作区调整。</div>
</div>
<div class="settings-shell collapsed" id="settingsShell">
<div class="section"><div class="title">连接与检测参数</div><div class="row">
<textarea id="panels_json" style="display:none"></textarea>
<div class="field s6"><label>管理端地址 (base_url)</label><input id="base_url" placeholder="https://your-cliproxy-host"></div>
<div class="field s6"><label>访问令牌 (token / cpa_password)</label><input id="token" type="password"></div>
<div class="field s2"><label>401 检测并发</label><input id="workers" type="number"></div>
<div class="field s2"><label>额度检测并发</label><input id="quota_workers" type="number"></div>
<div class="field s2"><label>删除并发</label><input id="delete_workers" type="number"></div>
<div class="field s2"><label>关闭并发</label><input id="close_workers" type="number"></div>
<div class="field s2"><label>恢复并发</label><input id="enable_workers" type="number"></div>
<div class="field s2"><label>重试次数</label><input id="retries" type="number"></div>
<div class="field s2"><label>超时秒</label><input id="timeout" type="number"></div>
<div class="field s2"><label>周额度阈值 (%)</label><input id="weekly_quota_threshold" type="number"></div>
<div class="field s2"><label>5 小时额度阈值 (%)</label><input id="primary_quota_threshold" type="number"></div>
<div class="field s2"><label>活跃账号目标数</label><input id="auto_keep_active_count" type="number"></div>
<div class="field s3"><label>账号类型筛选</label><input id="target_type"></div>
<div class="field s3"><label>Provider 筛选</label><input id="provider"></div>
<div class="field s6"><label>ChatGPT Account ID (可选)</label><input id="chatgpt_account_id"></div>
</div></div>
<div class="section"><div class="title">自动巡检设置</div><div class="row">
<div class="field s2"><label>巡检间隔 (分钟)</label><input id="auto_check_interval_minutes" type="number"></div>
<div class="field s2"><label>401 账号处理</label><select id="auto_401_action"><option value="close">停用并核查</option><option value="mark">仅标记</option><option value="delete">删除</option></select></div>
<div class="field s2"><label>额度耗尽账号处理</label><select id="auto_quota_action"><option value="close">关闭</option><option value="delete">删除</option><option value="mark">仅标记</option></select></div>
<div class="field s4"><label><input id="auto_allow_closed_scan" type="checkbox" style="width:auto;height:auto">不足时允许从已关闭账号补齐</label></div>
<div class="field s4"><label><input id="auto_recover_quota_reset" type="checkbox" style="width:auto;height:auto">额度重置后自动尝试恢复</label></div>
<div class="s2" style="display:flex;gap:8px"><button class="btn" id="btnAutoStart">启动自动巡检</button><button class="btn" id="btnAutoStop">停止</button></div>
</div><div class="note" id="autoLine">自动巡检状态: 未启动</div></div>
</div>
<div class="section"><div class="title-row"><div class="title">401统计</div><div class="title-actions"><button class="btn soft" id="btnExportCredentialIssue">导出全部过期</button><button class="btn soft" id="btnExportDeactivated">导出全部 deactive</button></div></div>
<div class="delete-stats" id="deleteStatsGrid"></div>
<div class="note" id="deleteStatsLine">统计加载中...</div>
<div class="note" id="deleteStatsRecent" style="margin-top:6px"></div>
</div>
<div class="section"><div class="title">额度耗尽统计</div>
<div class="delete-stats" id="quotaStatsGrid"></div>
<div class="note" id="quotaStatsLine">统计加载中...</div>
</div>
<div class="section"><div class="title">筛选与搜索</div><div class="row">
<div class="field s4"><label>关键词</label><input id="keyword" placeholder="账号/邮箱/错误信息"></div>
<div class="field s2"><label>状态筛选</label><select id="statusFilter"><option value="all">全部</option><option value="standby">备用</option><option value="active">活跃</option><option value="unknown">未知</option><option value="closed">已关闭</option><option value="invalid_401">401无效</option><option value="invalid_quota">额度耗尽</option></select></div>
<div class="s6 note">提示: 双击表格行可切换勾选状态。切换上方 CPA 工作区后，当前页面的参数、列表和手动操作都会跟着切换到对应面板。</div></div></div>
<div class="section"><div class="title">批量操作</div>
<div class="ops"><button class="btn" id="btnSelectAll">全选</button><button class="btn" id="btnSelectNone">取消全选</button><button class="btn" id="btnCheck401">检测401无效</button><button class="btn" id="btnCheckQuota">检测额度</button><button class="btn" id="btnCheckAll">检测（401+额度）</button><button class="btn" id="btnClose">关闭选中账号</button><button class="btn" id="btnRecover">恢复已关闭</button><button class="btn" id="btnAddStandby">加入备用池</button><button class="btn" id="btnRemoveStandby">备用转活跃</button><button class="btn danger" id="btnDelete">永久删除</button></div>
<div class="progress-wrap" id="progressWrap">
<div class="progress-text" id="progressText">准备中...</div>
<div class="progress-bar-outer"><div class="progress-bar-inner" id="progressBar" style="width:0%"></div></div>
<div class="progress-text" id="progressDetail"></div>
<div class="progress-stats" id="progressStats"></div>
</div>
<div class="note" id="actionLine">就绪</div></div>
<div class="table-wrap"><div class="scroll"><table><thead><tr><th style="width:42px">#</th><th style="width:320px">账号 / 邮箱</th><th style="width:120px">状态</th><th>额度详情</th><th style="width:290px">错误信息</th></tr></thead><tbody id="rowsBody"></tbody></table></div></div>
<div class="statusbar"><div id="footLeft">显示 0 / 0 个账号</div><div>HsMirageAI小站:ai.hsnb.fun</div></div></div>
<div class="modal-mask" id="helpMask"><div class="modal"><h3>使用说明</h3><pre>1. 单面板可直接填写 base_url 和 token；多面板请在“面板管理”里新增工作区。
2. 双击表格行可勾选/取消；也可以用全选按钮。
3. 检测类按钮支持 401、额度、联合检测。
4. 账号动作支持关闭、恢复、加入/移出备用、永久删除。
5. 自动巡检会按间隔循环执行联合检测，并按设置处理异常账号。
6. 恢复已关闭：默认检查全部非备用的已关闭账号；可按筛选缩小范围。
7. 备用转活跃：仅对勾选的备用账号做401+额度检测后再开启。
8. 所有耗时操作都会显示进度条、预计剩余时间和实时统计。
9. 多面板模式下，上方标签切换的是“当前工作区”；手动操作默认只针对当前面板，自动巡检仍按所有启用面板执行。
10. 连接、并发和自动巡检等详细设置默认折叠，按需展开“高级设置”即可。</pre><div style="text-align:right"><button class="btn" id="btnHelpClose">关闭</button></div></div></div>
<div class="modal-mask" id="panelEditorMask"><div class="modal panel-editor">
<h3 id="panelEditorTitle">新增工作区</h3>
<div class="row">
<div class="field s4"><label>面板名称</label><input id="panelEditName" maxlength="80" placeholder="例如 Team池"></div>
<div class="field s6"><label>管理端地址</label><input id="panelEditBaseUrl" maxlength="300" placeholder="https://panel.example.com"></div>
<div class="field s2"><label>是否启用</label><select id="panelEditEnabled"><option value="true">启用</option><option value="false">停用</option></select></div>
<div class="field" style="grid-column:1/-1"><label style="min-width:72px">访问令牌</label><input id="panelEditToken" type="password" maxlength="300" placeholder="token / cpa_password"></div>
</div>
<div class="note">这里可以直接改这个工作区的自动巡检策略。保存成功后，如果自动巡检正在运行，下一次执行会按这次保存后的版本重算。</div>
<div class="row">
<div class="field s3"><label>巡检间隔(分钟)</label><input id="panelEditAutoInterval" type="number" min="1"></div>
<div class="field s3"><label>401 处理</label><select id="panelEditAuto401"><option value="close">停用并核查</option><option value="mark">仅标记</option><option value="delete">删除</option></select></div>
<div class="field s3"><label>额度处理</label><select id="panelEditAutoQuota"><option value="close">关闭</option><option value="delete">删除</option><option value="mark">仅标记</option></select></div>
<div class="field s3"><label>活跃目标数</label><input id="panelEditAutoTarget" type="number" min="0"></div>
<div class="field s6"><label><input id="panelEditAutoAllowClosed" type="checkbox" style="width:auto;height:auto">不足时允许从已关闭账号补齐</label></div>
<div class="field s6"><label><input id="panelEditAutoRecoverQuota" type="checkbox" style="width:auto;height:auto">额度重置后自动尝试恢复</label></div>
</div>
<div class="err" id="panelEditorErr"></div>
<div style="display:flex;justify-content:flex-end;gap:8px"><button class="btn soft" id="btnPanelEditorCancel" type="button">取消</button><button class="btn" id="btnPanelEditorSave" type="button">保存工作区</button></div>
</div></div>
<script>
const IDS=["base_url","token","target_type","provider","workers","quota_workers","delete_workers","close_workers","enable_workers","timeout","retries","weekly_quota_threshold","primary_quota_threshold","chatgpt_account_id","auto_check_interval_minutes","auto_401_action","auto_quota_action","auto_keep_active_count"];
const NUM=new Set(["workers","quota_workers","delete_workers","close_workers","enable_workers","timeout","retries","weekly_quota_threshold","primary_quota_threshold","auto_check_interval_minutes","auto_keep_active_count"]);
const SEL=new Set();let ROWS=[];let SUM={total:0,active:0,unknown:0,closed:0,standby:0,invalid_401:0,invalid_quota:0,panels:0};let FULL_CONFIG={};let ACTIVE_PANEL_ID="";let AUTO_STATE={};
let PANEL_SWITCH_REQ=0;
let DELETE_STATS={tracking_started_at:0,global:{last_24h:0,last_7d:0,total:0,review_count:0,review_by_reason:{credential_issue:0,deactivated:0,other_401:0,unknown:0},by_source:{manual_delete:0,auto_401_delete:0,auto_401_close:0,auto_quota_delete:0},last_event:null},panels:{},recent_events:[],recent_review_entries:[]};
let QUOTA_STATS={updated_at:0,global:{invalid_quota:0,pending_recovery:0,reset_known:0,due_now:0,standby_quota:0,next_reset_at:0,next_recovery_at:0,auto_recover_enabled:false},panels:{}};
let AUTO_SCHEDULE={running:false,panels:{}};
let DELETE_STATS_RENDER_KEY="";
let QUOTA_STATS_RENDER_KEY="";
let LAST_PROGRESS_OP="";
let SETTINGS_COLLAPSED=true;
let PANEL_EDITOR_ID="";
const AUTH={enabled:false,authenticated:false,otp_required:false,otp_digits:6};
const esc=t=>String(t??"").replace(/[&<>\"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]));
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
function panelView(panel,cfg=FULL_CONFIG){const c=normalizeConfig(cfg);const p=panel||{};const auto401=String(p.auto_action_401??p.auto_401_action??c.auto_action_401??c.auto_401_action??"停用").trim().toLowerCase();const autoQuota=String(p.auto_action_quota??p.auto_quota_action??c.auto_action_quota??c.auto_quota_action??"关闭").trim().toLowerCase();return{base_url:p.base_url??c.base_url??"",token:p.token??p.cpa_password??c.token??c.cpa_password??"",target_type:p.target_type??c.target_type??"",provider:p.provider??c.provider??"",workers:p.workers??c.workers??0,quota_workers:p.quota_workers??c.quota_workers??0,delete_workers:p.delete_workers??c.delete_workers??0,close_workers:p.close_workers??c.close_workers??0,enable_workers:p.enable_workers??c.enable_workers??0,timeout:p.timeout??c.timeout??0,retries:p.retries??c.retries??0,weekly_quota_threshold:p.weekly_quota_threshold??c.weekly_quota_threshold??0,primary_quota_threshold:p.primary_quota_threshold??c.primary_quota_threshold??0,chatgpt_account_id:p.chatgpt_account_id??c.chatgpt_account_id??"",auto_check_interval_minutes:p.auto_interval_minutes??p.auto_check_interval_minutes??c.auto_interval_minutes??c.auto_check_interval_minutes??0,auto_401_action:(auto401==="close"||auto401==="disable"||auto401==="停用"||auto401==="关闭")?"close":((auto401==="mark"||auto401==="only_mark"||auto401==="仅标记")?"mark":"delete"),auto_quota_action:(autoQuota==="delete"||autoQuota==="del"||autoQuota==="remove"||autoQuota==="删除")?"delete":((autoQuota==="mark"||autoQuota==="only_mark"||autoQuota==="仅标记")?"mark":"close"),auto_keep_active_count:p.auto_keep_active_count??c.auto_keep_active_count??0,auto_allow_closed_scan:!!(p.auto_allow_scan_closed??p.auto_allow_closed_scan??c.auto_allow_closed_scan??c.auto_allow_closed_scan??false),auto_recover_quota_reset:!!(p.auto_recover_quota_reset??c.auto_recover_quota_reset??false)}}
function writeFieldValues(source){for(const id of IDS){const e=document.getElementById(id);if(!e)continue;e.value=(source&&source[id]!==undefined&&source[id]!==null)?source[id]:""}document.getElementById("auto_allow_closed_scan").checked=!!(source&&source.auto_allow_closed_scan);document.getElementById("auto_recover_quota_reset").checked=!!(source&&source.auto_recover_quota_reset)}
function readFieldValues(){const out={};for(const id of IDS){const e=document.getElementById(id);if(!e)continue;out[id]=NUM.has(id)?Number(e.value||0):e.value}out.auto_allow_closed_scan=!!document.getElementById("auto_allow_closed_scan").checked;out.auto_recover_quota_reset=!!document.getElementById("auto_recover_quota_reset").checked;return out}
function writePanelsTextarea(cfg=FULL_CONFIG){const panelsEl=document.getElementById("panels_json");if(panelsEl)panelsEl.value=configuredPanels(cfg).length?JSON.stringify(configuredPanels(cfg),null,2):""}
function shortUrl(v){try{const u=new URL(String(v||""));return `${u.protocol}//${u.host}`}catch(_){return String(v||"").replace(/^https?:\/\//,"")||"-"}}
function renderSettingsVisibility(){const shell=document.getElementById("settingsShell");const btn=document.getElementById("btnToggleSettings");if(shell)shell.classList.toggle("collapsed",!!SETTINGS_COLLAPSED);if(btn)btn.textContent=SETTINGS_COLLAPSED?"展开高级设置":"收起高级设置"}
function panelIndexById(id,cfg=FULL_CONFIG){return configuredPanels(cfg).findIndex(p=>p.id===id)}
function rootPanelDraft(cfg=FULL_CONFIG){return{name:"默认面板",base_url:cfg.base_url||"",token:cfg.token||cfg.cpa_password||"",enabled:true}}
function upsertPanels(nextPanels,activeId=""){const cfg=normalizeConfig(FULL_CONFIG);cfg.panels=normalizePanels(nextPanels);FULL_CONFIG=normalizeConfig(cfg);if(activeId)ACTIVE_PANEL_ID=String(activeId);const panels=configuredPanels(FULL_CONFIG);if(!panels.length){ACTIVE_PANEL_ID=""}else if(!panels.some(p=>p.id===ACTIVE_PANEL_ID)){ACTIVE_PANEL_ID=panels[0].id}writePanelsTextarea(FULL_CONFIG);return FULL_CONFIG}
function scheduleForPanel(panelId){const panels=(AUTO_SCHEDULE&&AUTO_SCHEDULE.panels)||{};return panels[String(panelId||"")]||{next_run_at:0,last_run_at:0,enabled:false}}
function panelAutoSummary(panel,cfg=FULL_CONFIG){const view=panelView(panel,cfg);const auto401=view.auto_401_action==="close"?"停用并核查":(view.auto_401_action==="mark"?"仅标记":"删除");const autoQuota=view.auto_quota_action==="delete"?"删除":(view.auto_quota_action==="mark"?"仅标记":"关闭");return`每 ${Number(view.auto_check_interval_minutes||0)} 分钟 · 401 ${auto401} · 额度 ${autoQuota}`}
function buildAutoSettingsMessage(panelId){const cfg=FULL_CONFIG;const panels=configuredPanels(cfg);const panel=panels.find(p=>p.id===panelId)||currentPanel(cfg);if(panel){const schedule=scheduleForPanel(panel.id);const summary=panelAutoSummary(panel,cfg);if(AUTO_SCHEDULE&&AUTO_SCHEDULE.running){if(Number(schedule.next_run_at||0)>0)return`已保存「${panel.name}」自动巡检设置：${summary}。自动巡检正在运行，下次将按新配置于 ${formatTs(schedule.next_run_at)} 执行。`;return`已保存「${panel.name}」自动巡检设置：${summary}。自动巡检正在运行，下次将按新配置执行。`}return`已保存「${panel.name}」自动巡检设置：${summary}。自动巡检下次启动后会按这版配置执行。`}const rootSummary=panelAutoSummary(null,cfg);const rootSchedule=Object.values((AUTO_SCHEDULE&&AUTO_SCHEDULE.panels)||{}).find(item=>Number((item&&item.next_run_at)||0)>0)||Object.values((AUTO_SCHEDULE&&AUTO_SCHEDULE.panels)||{})[0]||{next_run_at:0};if(AUTO_SCHEDULE&&AUTO_SCHEDULE.running){if(Number(rootSchedule.next_run_at||0)>0)return`已保存当前工作区自动巡检设置：${rootSummary}。自动巡检正在运行，下次将按新配置于 ${formatTs(rootSchedule.next_run_at)} 执行。`;return`已保存当前工作区自动巡检设置：${rootSummary}。自动巡检正在运行，下次将按新配置执行。`}return`已保存当前工作区自动巡检设置：${rootSummary}。自动巡检下次启动后会按这版配置执行。`}
function renderPanelTabs(){const wrap=document.getElementById("panelTabs");const bar=document.getElementById("panelBar");const panels=configuredPanels();if(!panels.length){wrap.innerHTML='<span class="note">当前为单面板模式</span>';bar.style.display="block";document.getElementById("panelScopeLine").textContent="当前为单面板工作区。点击下方“新增面板”后即可切换为多面板管理。";return}const current=currentPanel();wrap.innerHTML=panels.map(p=>`<button class="paneltab${current&&p.id===current.id?" active":""}" data-panel-id="${esc(p.id)}">${esc(p.name||p.id)}</button>`).join("");document.getElementById("panelScopeLine").textContent=`当前工作区: ${(current&&current.name)||"-"}。手动操作只作用这个面板；自动巡检仍会按所有启用面板轮询。`}
function renderPanelManager(){const list=document.getElementById("panelManagerList");const summary=document.getElementById("panelManagerSummary");const hint=document.getElementById("panelManagerHint");if(!list)return;const panels=configuredPanels();const current=currentPanel();if(!panels.length){const root=rootPanelDraft(FULL_CONFIG);list.innerHTML=`<div class="panel-manager-empty">当前还是单面板模式。你可以继续直接使用当前连接，也可以点击右上角“新增面板”，把它切换成更直观的多面板工作区管理。<br>当前连接: <b>${esc(shortUrl(root.base_url))}</b></div>`;if(summary)summary.textContent="当前为单面板模式，暂未创建独立工作区卡片。";if(hint)hint.textContent="创建第一个面板后，这里会显示卡片式工作区管理；高级设置仍然只编辑当前工作区。";return}list.innerHTML=panels.map(p=>{const currentMark=current&&p.id===current.id;const enabled=p.enabled!==false;const schedule=scheduleForPanel(p.id);const meta=[];meta.push(panelAutoSummary(p));if(Number(schedule.next_run_at||0)>0)meta.push(`下次 ${formatTs(schedule.next_run_at)}`);meta.push(enabled?"自动巡检可用":"已停用，不参与自动巡检");return`<div class="panel-card${currentMark?" active":""}${enabled?"":" disabled"}" data-panel-id="${esc(p.id)}"><div class="panel-card-top"><div><div class="panel-card-title">${esc(p.name||p.id)}</div><div class="panel-badges"><span class="panel-badge${currentMark?" active":""}">${currentMark?"当前工作区":"可切换工作区"}</span><span class="panel-badge ${enabled?"ok":"off"}">${enabled?"已启用":"已停用"}</span></div></div><label class="panel-toggle"><input type="checkbox" data-panel-toggle="enabled" data-panel-id="${esc(p.id)}" ${enabled?"checked":""}>启用</label></div><div class="panel-card-url">${esc(shortUrl(p.base_url))}</div><div class="panel-card-meta">${esc(meta.join(" · "))}</div><div class="panel-card-actions"><button class="btn soft" data-panel-action="switch" data-panel-id="${esc(p.id)}">进入工作区</button><button class="btn soft" data-panel-action="edit" data-panel-id="${esc(p.id)}">编辑设置</button><button class="btn soft" data-panel-action="duplicate" data-panel-id="${esc(p.id)}">复制</button><button class="btn danger" data-panel-action="delete" data-panel-id="${esc(p.id)}">删除</button></div></div>`}).join("");const enabledCount=panels.filter(p=>p.enabled!==false).length;if(summary)summary.textContent=`共 ${panels.length} 个工作区，已启用 ${enabledCount} 个${current?`，当前为 ${current.name}`:""}`;if(hint)hint.textContent="每张卡片都会显示该工作区的自动巡检策略和下次执行时间；直接点“编辑设置”即可修改。"}
function openPanelEditor(id=""){const cfg=applyCurrentWorkspaceToConfig();const panels=configuredPanels(cfg);const editing=panels.find(p=>p.id===id)||null;const seed=!panels.length?rootPanelDraft(cfg):null;const draftPanel=editing||seed||null;const draft=editing?{name:editing.name||"",base_url:editing.base_url||"",token:editing.token||editing.cpa_password||"",enabled:editing.enabled!==false}:{name:(seed&&seed.name)||`面板${panels.length+1}`,base_url:(seed&&seed.base_url)||"",token:(seed&&seed.token)||"",enabled:seed?seed.enabled!==false:true};const view=panelView(draftPanel,cfg);PANEL_EDITOR_ID=editing?editing.id:"";document.getElementById("panelEditorTitle").textContent=editing?"编辑工作区":"新增工作区";document.getElementById("panelEditName").value=draft.name||"";document.getElementById("panelEditBaseUrl").value=draft.base_url||"";document.getElementById("panelEditToken").value=draft.token||"";document.getElementById("panelEditEnabled").value=draft.enabled===false?"false":"true";document.getElementById("panelEditAutoInterval").value=Number(view.auto_check_interval_minutes||0);document.getElementById("panelEditAuto401").value=view.auto_401_action||"close";document.getElementById("panelEditAutoQuota").value=view.auto_quota_action||"close";document.getElementById("panelEditAutoTarget").value=Number(view.auto_keep_active_count||0);document.getElementById("panelEditAutoAllowClosed").checked=!!view.auto_allow_closed_scan;document.getElementById("panelEditAutoRecoverQuota").checked=!!view.auto_recover_quota_reset;document.getElementById("panelEditorErr").textContent="";document.getElementById("panelEditorMask").style.display="flex"}
function closePanelEditor(){PANEL_EDITOR_ID="";document.getElementById("panelEditorMask").style.display="none";document.getElementById("panelEditorErr").textContent=""}
async function persistConfig(message="配置已保存"){try{document.getElementById("actionLine").textContent="保存中...";const d=await j("/api/run",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"state",config:rcfg(),active_panel_id:ACTIVE_PANEL_ID||""})});if(d.state)sync(d.state);const finalMessage=typeof message==="function"?message(d.state||null):message;document.getElementById("actionLine").textContent=finalMessage||"配置已保存";return d}catch(e){if(e.code===401){showLogin(e.message);return null}document.getElementById("actionLine").textContent=`失败: ${e.message}`;return null}}
async function savePanelEditor(){const name=(document.getElementById("panelEditName").value||"").trim();const baseUrl=(document.getElementById("panelEditBaseUrl").value||"").trim();const token=(document.getElementById("panelEditToken").value||"").trim();const enabled=document.getElementById("panelEditEnabled").value!=="false";const autoInterval=Math.max(1,Number(document.getElementById("panelEditAutoInterval").value||0)||0);const auto401=document.getElementById("panelEditAuto401").value||"close";const autoQuota=document.getElementById("panelEditAutoQuota").value||"close";const autoTarget=Math.max(0,Number(document.getElementById("panelEditAutoTarget").value||0)||0);const autoAllowClosed=!!document.getElementById("panelEditAutoAllowClosed").checked;const autoRecoverQuota=!!document.getElementById("panelEditAutoRecoverQuota").checked;const errEl=document.getElementById("panelEditorErr");if(!name){errEl.textContent="请输入面板名称";return}if(!baseUrl){errEl.textContent="请输入管理端地址";return}if(!/^https?:\/\//i.test(baseUrl)){errEl.textContent="管理端地址必须以 http:// 或 https:// 开头";return}if(!token){errEl.textContent="请输入访问令牌";return}if(autoInterval<1){errEl.textContent="巡检间隔至少为 1 分钟";return}const map401=auto401==="close"?"停用":(auto401==="mark"?"仅标记":"删除");const cfg=applyCurrentWorkspaceToConfig();const panels=configuredPanels(cfg);let activeTarget=PANEL_EDITOR_ID||"";if(PANEL_EDITOR_ID){const idx=panelIndexById(PANEL_EDITOR_ID,cfg);if(idx<0){errEl.textContent="要编辑的面板不存在";return}panels[idx]={...panels[idx],name,base_url:baseUrl,token,cpa_password:token,enabled,id:PANEL_EDITOR_ID,auto_interval_minutes:autoInterval,auto_action_401:map401,auto_action_quota:autoQuota==="delete"?"删除":(autoQuota==="mark"?"仅标记":"关闭"),auto_keep_active_count:autoTarget,auto_allow_scan_closed:autoAllowClosed,auto_recover_quota_reset:autoRecoverQuota}}else{activeTarget=panelSlug(name)||`panel-${panels.length+1}`;panels.push({id:activeTarget,name,base_url:baseUrl,token,cpa_password:token,enabled,auto_interval_minutes:autoInterval,auto_action_401:map401,auto_action_quota:autoQuota==="delete"?"删除":(autoQuota==="mark"?"仅标记":"关闭"),auto_keep_active_count:autoTarget,auto_allow_scan_closed:autoAllowClosed,auto_recover_quota_reset:autoRecoverQuota})}const targetPanelId=activeTarget||PANEL_EDITOR_ID;upsertPanels(panels,activeTarget);renderWorkspaceFields();head();draw();closePanelEditor();await persistConfig(()=>buildAutoSettingsMessage(targetPanelId))}
function applyPanelViewToRoot(cfg,panel){const view=panelView(panel,cfg);Object.assign(cfg,{base_url:view.base_url,token:view.token,cpa_password:view.token,target_type:view.target_type,provider:view.provider,workers:view.workers,quota_workers:view.quota_workers,delete_workers:view.delete_workers,close_workers:view.close_workers,enable_workers:view.enable_workers,timeout:view.timeout,retries:view.retries,weekly_quota_threshold:view.weekly_quota_threshold,primary_quota_threshold:view.primary_quota_threshold,chatgpt_account_id:view.chatgpt_account_id,auto_interval_minutes:view.auto_check_interval_minutes,auto_action_401:view.auto_401_action==="close"?"停用":(view.auto_401_action==="mark"?"仅标记":"删除"),auto_action_quota:view.auto_quota_action==="delete"?"删除":(view.auto_quota_action==="mark"?"仅标记":"关闭"),auto_keep_active_count:view.auto_keep_active_count,auto_allow_scan_closed:view.auto_allow_closed_scan,auto_recover_quota_reset:view.auto_recover_quota_reset})}
function renderWorkspaceFields(){const panel=currentPanel();if(panel)writeFieldValues(panelView(panel));else writeFieldValues(panelView(null));renderPanelTabs();renderPanelManager();renderSettingsVisibility()}
function applyCurrentWorkspaceToConfig(){let cfg=normalizeConfig(FULL_CONFIG);cfg.panels=readPanelsConfig();const fields=readFieldValues();if(cfg.panels.length){let panel=currentPanel(cfg);if(!panel)panel=cfg.panels[0]||null;if(panel){Object.assign(panel,{base_url:fields.base_url,token:fields.token,cpa_password:fields.token,target_type:fields.target_type,provider:fields.provider,workers:fields.workers,quota_workers:fields.quota_workers,delete_workers:fields.delete_workers,close_workers:fields.close_workers,enable_workers:fields.enable_workers,timeout:fields.timeout,retries:fields.retries,weekly_quota_threshold:fields.weekly_quota_threshold,primary_quota_threshold:fields.primary_quota_threshold,chatgpt_account_id:fields.chatgpt_account_id,auto_interval_minutes:fields.auto_check_interval_minutes,auto_action_401:fields.auto_401_action==="close"?"停用":(fields.auto_401_action==="mark"?"仅标记":"删除"),auto_action_quota:fields.auto_quota_action==="delete"?"删除":(fields.auto_quota_action==="mark"?"仅标记":"关闭"),auto_keep_active_count:fields.auto_keep_active_count,auto_allow_scan_closed:fields.auto_allow_closed_scan,auto_recover_quota_reset:fields.auto_recover_quota_reset})}}else{Object.assign(cfg,{base_url:fields.base_url,token:fields.token,cpa_password:fields.token,target_type:fields.target_type,provider:fields.provider,workers:fields.workers,quota_workers:fields.quota_workers,delete_workers:fields.delete_workers,close_workers:fields.close_workers,enable_workers:fields.enable_workers,timeout:fields.timeout,retries:fields.retries,weekly_quota_threshold:fields.weekly_quota_threshold,primary_quota_threshold:fields.primary_quota_threshold,chatgpt_account_id:fields.chatgpt_account_id,auto_interval_minutes:fields.auto_check_interval_minutes,auto_action_401:fields.auto_401_action==="close"?"停用":(fields.auto_401_action==="mark"?"仅标记":"删除"),auto_action_quota:fields.auto_quota_action==="delete"?"删除":(fields.auto_quota_action==="mark"?"仅标记":"关闭"),auto_keep_active_count:fields.auto_keep_active_count,auto_allow_scan_closed:fields.auto_allow_closed_scan,auto_recover_quota_reset:fields.auto_recover_quota_reset})}FULL_CONFIG=normalizeConfig(cfg);writePanelsTextarea(FULL_CONFIG);return FULL_CONFIG}
function rcfg(){return applyCurrentWorkspaceToConfig()}
function wcfg(c){FULL_CONFIG=normalizeConfig(c);currentPanel(FULL_CONFIG);writePanelsTextarea(FULL_CONFIG);renderWorkspaceFields()}
function setPanelTabsBusy(busy){document.querySelectorAll("#panelTabs .paneltab").forEach(btn=>{btn.disabled=!!busy})}
function currentPanelRows(){const panel=currentPanel();return panel?ROWS.filter(r=>r.panel_id===panel.id):ROWS}
async function refreshActivePanelData(panelId){const reqId=++PANEL_SWITCH_REQ;const targetId=String(panelId||ACTIVE_PANEL_ID||"");try{const d=await j("/api/run",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"refresh",config:rcfg(),active_panel_id:targetId})});if(reqId!==PANEL_SWITCH_REQ)return;if(d.state)sync(d.state);const panel=currentPanel();document.getElementById("actionLine").textContent=panel?`已切换到 ${panel.name}，${d.message||"刷新完成"}`:(d.message||"刷新完成")}catch(e){if(reqId!==PANEL_SWITCH_REQ)return;if(e.code===401){showLogin(e.message);return}document.getElementById("actionLine").textContent=`失败: ${e.message}`}finally{if(reqId===PANEL_SWITCH_REQ)setPanelTabsBusy(false)}}
async function setActivePanel(id){try{const cfg=applyCurrentWorkspaceToConfig();if(id)ACTIVE_PANEL_ID=String(id);const panel=currentPanel(cfg);SEL.clear();renderWorkspaceFields();head();draw();if(!panel)return;setPanelTabsBusy(true);document.getElementById("actionLine").textContent=`已切换到 ${panel.name}，正在刷新列表...`;await refreshActivePanelData(panel.id)}catch(e){setPanelTabsBusy(false);document.getElementById("actionLine").textContent=`失败: ${e.message}`}}
function frows(){const kw=(document.getElementById("keyword").value||"").trim().toLowerCase();const st=document.getElementById("statusFilter").value||"all";const panel=currentPanel();return ROWS.filter(r=>{if(panel&&r.panel_id!==panel.id)return false;if(st!=="all"&&r.status_key!==st)return false;if(!kw)return true;return[r.panel_name,r.name,r.account,r.status,r.usage,r.error].join(" ").toLowerCase().includes(kw)})}
function statusBadge(r){const key=String(r&&r.status_key||"unknown");const label=String(r&&r.status||"未知");return`<span class="status-chip status-${esc(key)}">${esc(label)}</span>`}
function renderHero(auto=AUTO_STATE){const grid=document.getElementById("heroGrid");if(!grid)return;const panel=currentPanel();const rows=currentPanelRows();const summary={total:rows.length,active:rows.filter(r=>r.status_key==="active").length,closed:rows.filter(r=>r.status_key==="closed").length,standby:rows.filter(r=>r.status_key==="standby").length,invalid:rows.filter(r=>r.status_key==="invalid_401"||r.status_key==="invalid_quota").length};const scope=panel?panel.name:"全部面板";const cards=[{label:"当前工作区",value:scope,sub:`${panel?"手动操作只作用这个面板":"当前为全局视角"}`},{label:"活跃账号",value:String(summary.active),sub:`总量 ${summary.total} · 关闭 ${summary.closed}`},{label:"风险账号",value:String(summary.invalid),sub:`401/额度异常待处理${summary.standby?` · 备用 ${summary.standby}`:""}`},{label:"自动巡检",value:(auto&&auto.running)?"运行中":"已停止",sub:(auto&&auto.status)||"未启动"}];grid.innerHTML=cards.map(card=>`<div class="hero-card"><div class="hero-label">${esc(card.label)}</div><div class="hero-value">${esc(card.value)}</div><div class="hero-sub">${esc(card.sub)}</div></div>`).join("")}
function draw(){const rows=frows();const tb=document.getElementById("rowsBody");if(!rows.length){tb.innerHTML='<tr><td colspan="5">无数据</td></tr>'}else{tb.innerHTML=rows.map(r=>`<tr class="${SEL.has(r.row_key)?"sel":""}" data-key="${esc(r.row_key)}"><td><input type="checkbox" data-key="${esc(r.row_key)}" ${SEL.has(r.row_key)?"checked":""}></td><td title="${esc(r.account||r.name||"-")}">${esc(r.name||r.account||"-")}</td><td>${statusBadge(r)}</td><td title="${esc(r.usage||"")}">${esc(r.usage||"")}</td><td title="${esc(r.error||"")}">${esc(r.error||"")}</td></tr>`).join("")}const panel=currentPanel();const panelRows=currentPanelRows();document.getElementById("footLeft").textContent=panel?`当前面板 ${panel.name}，显示 ${rows.length} / ${panelRows.length} 个账号`:`显示 ${rows.length} / ${SUM.total||0} 个账号`}
function emptyDeleteBucket(panelId="",panelName=""){return{panel_id:panelId,panel_name:panelName,last_24h:0,last_7d:0,total:0,review_count:0,review_by_reason:{credential_issue:0,deactivated:0,other_401:0,unknown:0},by_source:{manual_delete:0,auto_401_delete:0,auto_401_close:0,auto_quota_delete:0},last_event:null}}
function reviewReasonLabel(kind){return({credential_issue:"凭证失效",deactivated:"账号停用",other_401:"其他401",unknown:"未分类"}[String(kind||"")]||"未分类")}
function emptyQuotaBucket(panelId="",panelName=""){return{panel_id:panelId,panel_name:panelName,invalid_quota:0,pending_recovery:0,reset_known:0,due_now:0,standby_quota:0,next_reset_at:0,next_recovery_at:0,auto_recover_enabled:false}}
function formatTs(ts){const n=Number(ts||0);if(!n)return"暂无";const d=new Date(n*1000);if(Number.isNaN(d.getTime()))return"暂无";const p=v=>String(v).padStart(2,"0");return`${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`}
function deleteSourceLabel(src){return({manual_delete:"手动删除",auto_401_delete:"自动401删除",auto_401_close:"自动401停用",auto_quota_delete:"自动额度删除"}[String(src||"")]||String(src||"未知来源"))}
function activeDeleteBucket(){const panel=currentPanel();if(!panel)return DELETE_STATS.global||emptyDeleteBucket();const panels=(DELETE_STATS&&DELETE_STATS.panels)||{};return panels[panel.id]||emptyDeleteBucket(panel.id,panel.name)}
function activeQuotaBucket(){const panel=currentPanel();if(!panel)return QUOTA_STATS.global||emptyQuotaBucket();const panels=(QUOTA_STATS&&QUOTA_STATS.panels)||{};return panels[panel.id]||emptyQuotaBucket(panel.id,panel.name)}
function export401FilenameFromHeader(resp, fallback){const cd=resp.headers.get("Content-Disposition")||"";const m=cd.match(/filename=\"?([^\";]+)\"?/i);return m&&m[1]?m[1]:fallback}
async function export401Review(reasonKind){const globalBucket=(DELETE_STATS&&DELETE_STATS.global)||emptyDeleteBucket();const byReason=globalBucket.review_by_reason||{};const count=Number(byReason[reasonKind]||0);const reasonLabel=reviewReasonLabel(reasonKind);if(count<=0){document.getElementById("actionLine").textContent=`当前全局没有可导出的${reasonLabel}名单`;return}try{document.getElementById("actionLine").textContent=`正在导出全部${reasonLabel}名单...`;const params=new URLSearchParams();params.set("reason_kind",reasonKind);const resp=await fetch(`/api/review-401-export?${params.toString()}`,{credentials:"same-origin"});if(resp.status===401){showLogin("未登录或会话已过期，请重新登录。");return}if(!resp.ok){let text="";try{text=await resp.text()}catch(_){}throw new Error(text||`HTTP ${resp.status}`)}const blob=await resp.blob();const href=URL.createObjectURL(blob);const a=document.createElement("a");a.href=href;a.download=export401FilenameFromHeader(resp,`${reasonKind}-review-401.json`);document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(href),1000);document.getElementById("actionLine").textContent=`已导出全部${reasonLabel}名单，共 ${count} 条`}catch(e){document.getElementById("actionLine").textContent=`导出失败: ${e.message}`}}
function renderDeleteStats(force=false){const grid=document.getElementById("deleteStatsGrid");const line=document.getElementById("deleteStatsLine");const recentEl=document.getElementById("deleteStatsRecent");if(!grid||!line||!recentEl)return;const panel=currentPanel();const bucket=activeDeleteBucket();const globalBucket=(DELETE_STATS&&DELETE_STATS.global)||emptyDeleteBucket();const bySource=bucket.by_source||{};const byReason=bucket.review_by_reason||{};const globalByReason=globalBucket.review_by_reason||{};const last=bucket.last_event||null;const reviewCount=Number(bucket.review_count||0);const unknownCount=Number(byReason.unknown||0)+Number(byReason.other_401||0);const scope=panel?`当前面板 ${panel.name}`:"全部面板";const key=JSON.stringify({scope:panel?panel.id:"all",bucket,recent:(DELETE_STATS&&DELETE_STATS.recent_events)||[],review:(DELETE_STATS&&DELETE_STATS.recent_review_entries)||[]});if(!force&&key===DELETE_STATS_RENDER_KEY)return;DELETE_STATS_RENDER_KEY=key;const cards=[{label:"近24小时新增401",value:Number(bucket.last_24h||0),sub:"按唯一账号统计已进入401处理链的新增账号"},{label:"近7天新增401",value:Number(bucket.last_7d||0),sub:`${scope}`},{label:"凭证过期",value:Number(byReason.credential_issue||0),sub:`当前视图 ${Number(byReason.credential_issue||0)} · 全部可导出 ${Number(globalByReason.credential_issue||0)}`},{label:"deactive 账号",value:Number(byReason.deactivated||0),sub:`当前视图 ${Number(byReason.deactivated||0)} · 全部可导出 ${Number(globalByReason.deactivated||0)}`},{label:"未分类401",value:unknownCount,sub:"暂未命中特征码的401，继续保留人工复核"},{label:"最近一次401处理",value:last?`${Number(last.count||0)} 个`:"暂无",sub:last?`${last.panel_name||scope} · ${last.source_label||deleteSourceLabel(last.source)} · ${formatTs(last.ts)}`:"暂无最近401处理记录"}];grid.innerHTML=cards.map(card=>`<div class="delete-card"><div class="k">${esc(card.label)}</div><div class="v">${esc(String(card.value))}</div><div class="s">${esc(card.sub)}</div></div>`).join("");const started=formatTs(DELETE_STATS&&DELETE_STATS.tracking_started_at);line.textContent=`${scope} · 当前核查名单总数 ${reviewCount}；两个导出按钮固定导出全部工作区。历史自动删除 ${Number(bySource.auto_401_delete||0)} 条暂不细分。统计开始于 ${started}`;const review=Array.isArray(DELETE_STATS&&DELETE_STATS.recent_review_entries)?DELETE_STATS.recent_review_entries:[];recentEl.textContent=review.length?`最近加入核查名单: ${review.slice(0,3).map(item=>`${formatTs(item.last_seen_at)} ${item.panel_name||item.panel_id||"-"} ${reviewReasonLabel(item.reason_kind)} ${item.account||item.name}`).join(" | ")}`:"暂无401核查名单记录。"}
function renderQuotaStats(force=false){const grid=document.getElementById("quotaStatsGrid");const line=document.getElementById("quotaStatsLine");if(!grid||!line)return;const panel=currentPanel();const bucket=activeQuotaBucket();const scope=panel?`当前面板 ${panel.name}`:"全部面板";const key=JSON.stringify({scope:panel?panel.id:"all",bucket});if(!force&&key===QUOTA_STATS_RENDER_KEY)return;QUOTA_STATS_RENDER_KEY=key;const cards=[{label:"当前额度耗尽",value:Number(bucket.invalid_quota||0),sub:`${scope}`},{label:"已关闭待恢复",value:Number(bucket.pending_recovery||0),sub:`已记录重置时间 ${Number(bucket.reset_known||0)}`},{label:"到点待检查",value:Number(bucket.due_now||0),sub:bucket.auto_recover_enabled?"自动恢复已开启":"自动恢复未开启"},{label:"下次恢复检查",value:(bucket.next_recovery_at?formatTs(bucket.next_recovery_at):"暂无"),sub:`最近额度重置 ${bucket.next_reset_at?formatTs(bucket.next_reset_at):"暂无"} · 备用池额度耗尽 ${Number(bucket.standby_quota||0)}`}] ;grid.innerHTML=cards.map(card=>`<div class="delete-card"><div class="k">${esc(card.label)}</div><div class="v">${esc(String(card.value))}</div><div class="s">${esc(card.sub)}</div></div>`).join("");line.textContent=`${scope} · 这里只统计当前仍处于额度耗尽状态的账号；自动巡检等待阶段不会每秒对账号做401检测。`}
function head(auto=AUTO_STATE,force=false){const panel=currentPanel();const panelRows=currentPanelRows();const panelSummary={total:panelRows.length,invalid_401:panelRows.filter(r=>r.status_key==="invalid_401").length,invalid_quota:panelRows.filter(r=>r.status_key==="invalid_quota").length,active:panelRows.filter(r=>r.status_key==="active").length,unknown:panelRows.filter(r=>r.status_key==="unknown").length,closed:panelRows.filter(r=>r.status_key==="closed").length,standby:panelRows.filter(r=>r.status_key==="standby").length};document.getElementById("summaryLine").textContent=panel?`当前工作区 ${panel.name} · 活跃 ${panelSummary.active||0} · 关闭 ${panelSummary.closed||0} · 异常 ${((panelSummary.invalid_401||0)+(panelSummary.invalid_quota||0))||0} · 全部面板 ${SUM.panels||0}`:`全部面板视图 · 活跃 ${SUM.active||0} · 关闭 ${SUM.closed||0} · 异常 ${((SUM.invalid_401||0)+(SUM.invalid_quota||0))||0}`;document.getElementById("autoLine").textContent=`自动巡检状态: ${(auto&&auto.status)||"未启动"} (${auto&&auto.running?"运行中":"停止"})`;renderHero(auto);renderDeleteStats(force);renderQuotaStats(force)}
function sync(s){if(!s)return;wcfg(s.config||{});ROWS=Array.isArray(s.rows)?s.rows:[];SUM=s.summary||SUM;AUTO_STATE=s.auto||{};AUTO_SCHEDULE=s.auto_schedule||AUTO_SCHEDULE;DELETE_STATS=s.deletion_stats||DELETE_STATS;QUOTA_STATS=s.quota_stats||QUOTA_STATS;const ns=new Set(ROWS.map(x=>x.row_key));for(const n of Array.from(SEL)){if(!ns.has(n))SEL.delete(n)}head(AUTO_STATE,true);draw()}
async function j(url,opt){const r=await fetch(url,opt);let d={};try{d=await r.json()}catch(_){d={}}if(r.status===401){const e=new Error("未登录或会话已过期，请重新登录。");e.code=401;throw e}if(!r.ok||d&&d.ok===false)throw new Error((d&&d.error)||`HTTP ${r.status}`);return d}
function detectRows(){const s=Array.from(SEL);return s.length?s:frows().map(x=>x.row_key)}

function formatETA(s){if(s==null||s<0)return"计算中...";if(s===0)return"即将完成";s=Math.round(s);if(s<60)return s+"秒";if(s<3600){return Math.floor(s/60)+"分"+s%60+"秒"}return Math.floor(s/3600)+"时"+Math.floor((s%3600)/60)+"分"}
function formatElapsed(t){if(!t||t<=0)return"";const s=Math.round(Date.now()/1000-t);if(s<0)return"";if(s<60)return s+"秒";if(s<3600)return Math.floor(s/60)+"分"+s%60+"秒";return Math.floor(s/3600)+"时"+Math.floor((s%3600)/60)+"分"}

const EXTRA_LABELS={"invalid_401":"401无效","invalid_quota":"额度耗尽","live_401":"当前401总数","live_quota":"当前额度耗尽总数","live_active":"当前活跃","live_closed":"当前已关闭","handled_401":"已处理401","handled_quota":"已处理额度","refill_enabled":"已补位","next_scan_in":"下次巡检(秒)","panel_name":"当前面板","panel_index":"面板序号","panel_total":"面板总数"};
const BAD_KEYS=new Set(["invalid_401","invalid_quota","live_401","live_quota"]);

let PROGRESS_TIMER=null;
function stopProgressPoll(){if(PROGRESS_TIMER){clearInterval(PROGRESS_TIMER);PROGRESS_TIMER=null}LAST_PROGRESS_OP=""}
function showProgressBar(){document.getElementById("progressWrap").classList.add("active")}
function hideProgressBar(){document.getElementById("progressWrap").classList.remove("active")}

function updateProgressUI(p){
if(!p||!p.op)return;
const wrap=document.getElementById("progressWrap");
const textEl=document.getElementById("progressText");
const barEl=document.getElementById("progressBar");
const detailEl=document.getElementById("progressDetail");
const statsEl=document.getElementById("progressStats");
const total=Number(p.total||0);const done=Number(p.done||0);
const success=Number(p.success||0);const failed=Number(p.failed||0);
const pct=total>0?Math.min(100,Math.floor(done*100/total)):0;
const label=p.op_label||p.op||"处理中";
const phase=p.phase||"";const phaseIdx=Number(p.phase_index||0);const phaseTotal=Number(p.phase_total||0);
const eta=p.eta_seconds;const startedAt=p.started_at||0;const msg=p.message||"";

wrap.classList.add("active");
barEl.style.width=pct+"%";
barEl.textContent=pct>5?(pct+"%"):"";

let title=[`<b>${esc(label)}</b>`];
if(phaseTotal>1&&phase)title.push(`阶段${phaseIdx}/${phaseTotal}: ${esc(phase)}`);
title.push(`${done}/${total} (${pct}%)`);
textEl.innerHTML=title.join(" — ");

let det=[];
det.push(`成功: ${success}`);
if(failed>0)det.push(`<span style="color:#d73662">失败: ${failed}</span>`);
det.push(`预计剩余: <b>${formatETA(eta)}</b>`);
if(startedAt>0)det.push(`已用: ${formatElapsed(startedAt)}`);
if(msg)det.push(esc(msg));
if(p.last_name&&p.running)det.push(`最新: ${esc(p.last_name).substring(0,30)}`);
detailEl.innerHTML=det.join(" &nbsp;|&nbsp; ");

const extra=p.extra||{};
const keys=Object.keys(extra);
if(keys.length){
let html="";
for(const k of keys){
const v=extra[k];if(v===null||v===undefined)continue;
const lbl=EXTRA_LABELS[k]||k;
const bad=BAD_KEYS.has(k)&&Number(v)>0;
html+=`<span class="ps-item${bad?" bad":""}">${esc(lbl)}: <b>${esc(String(v))}</b></span>`;
}
statsEl.innerHTML=html;
}else{statsEl.innerHTML=""}
}

async function pollProgressOnce(){
try{const d=await j("/api/progress");const p=d.progress||{};const op=String(p.op||"");if(LAST_PROGRESS_OP&&LAST_PROGRESS_OP!=="auto_wait"&&(op==="auto_wait"||!op)){try{const s=await j("/api/state");if(s.state)sync(s.state)}catch(_){}}LAST_PROGRESS_OP=op;if(!p.op)return false;updateProgressUI(p);return!!p.running}
catch(e){if(e.code===401){showLogin(e.message);stopProgressPoll()}return false}
}

async function startProgressPoll(){stopProgressPoll();showProgressBar();await pollProgressOnce();
PROGRESS_TIMER=setInterval(async()=>{const r=await pollProgressOnce();if(!r&&PROGRESS_TIMER){setTimeout(()=>{if(!PROGRESS_TIMER)return;hideProgressBar();stopProgressPoll()},4000)}},600)}

const OPS_WITH_PROGRESS=new Set(["refresh","check_401","check_quota","check_all","close","recover_closed","add_standby","remove_standby","delete","auto_start"]);

async function run(a,needSel=false,ask=""){
try{
let names=[];
if(["check_401","check_quota","check_all"].includes(a)){names=detectRows()}
else if(needSel){names=Array.from(SEL);if(!names.length){alert("请先勾选账号");return}}
if(ask&&!window.confirm(ask))return;
document.getElementById("actionLine").textContent="执行中...";
if(OPS_WITH_PROGRESS.has(a))await startProgressPoll();
const d=await j("/api/run",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:a,config:rcfg(),selected_rows:names,active_panel_id:ACTIVE_PANEL_ID||""})});
if(d.state)sync(d.state);
if(OPS_WITH_PROGRESS.has(a)){await pollProgressOnce();setTimeout(()=>{stopProgressPoll();hideProgressBar()},4000)}
document.getElementById("actionLine").textContent=d.message||"执行完成";
}catch(e){stopProgressPoll();hideProgressBar();if(e.code===401){showLogin(e.message);return}document.getElementById("actionLine").textContent=`失败: ${e.message}`}}

/* 自动巡检进度轮询：启动后持续轮询直到手动停止 */
let AUTO_PROGRESS_TIMER=null;
function startAutoProgressPoll(){
if(AUTO_PROGRESS_TIMER)return;
showProgressBar();
AUTO_PROGRESS_TIMER=setInterval(async()=>{try{await pollProgressOnce()}catch(_){}},1000);
}
function stopAutoProgressPoll(){if(AUTO_PROGRESS_TIMER){clearInterval(AUTO_PROGRESS_TIMER);AUTO_PROGRESS_TIMER=null}hideProgressBar()}

document.getElementById("keyword").addEventListener("input",draw);document.getElementById("statusFilter").addEventListener("change",draw);
document.getElementById("rowsBody").addEventListener("change",e=>{const n=e.target&&e.target.dataset&&e.target.dataset.key;if(!n)return;e.target.checked?SEL.add(n):SEL.delete(n);draw()});
document.getElementById("rowsBody").addEventListener("dblclick",e=>{const tr=e.target.closest("tr[data-key]");if(!tr)return;const n=tr.dataset.key;SEL.has(n)?SEL.delete(n):SEL.add(n);draw()});
document.getElementById("panelTabs").addEventListener("click",async e=>{const btn=e.target.closest("[data-panel-id]");if(!btn||btn.disabled)return;await setActivePanel(btn.dataset.panelId||"")});
document.getElementById("panelManagerList").addEventListener("click",async e=>{const btn=e.target.closest("[data-panel-action]");if(!btn)return;const action=btn.dataset.panelAction||"";const panelId=btn.dataset.panelId||"";if(action==="switch"){await setActivePanel(panelId);return}if(action==="edit"){openPanelEditor(panelId);return}const cfg=applyCurrentWorkspaceToConfig();const panels=configuredPanels(cfg);const idx=panelIndexById(panelId,cfg);if(idx<0)return;if(action==="duplicate"){const src=panels[idx]||{};const clone={...src,id:`${src.id||panelId}-copy`,name:`${src.name||"面板"} 副本`,enabled:src.enabled!==false};panels.splice(idx+1,0,clone);upsertPanels(panels,clone.id);renderWorkspaceFields();head();draw();await persistConfig("面板已复制");return}if(action==="delete"){if(!window.confirm(`确认删除工作区「${(panels[idx]&&panels[idx].name)||panelId}」？`))return;const removed=panels[idx];panels.splice(idx,1);if(!panels.length){const nextCfg=normalizeConfig(FULL_CONFIG);applyPanelViewToRoot(nextCfg,removed);nextCfg.panels=[];FULL_CONFIG=normalizeConfig(nextCfg);ACTIVE_PANEL_ID="";writePanelsTextarea(FULL_CONFIG)}else{const fallback=panels.find(p=>p.enabled!==false)||panels[0];upsertPanels(panels,(ACTIVE_PANEL_ID===panelId&&fallback)?fallback.id:ACTIVE_PANEL_ID)}renderWorkspaceFields();head();draw();await persistConfig("面板已删除")}});
document.getElementById("panelManagerList").addEventListener("change",async e=>{const input=e.target.closest('[data-panel-toggle="enabled"]');if(!input)return;const panelId=input.dataset.panelId||"";const enabled=!!input.checked;const cfg=applyCurrentWorkspaceToConfig();const panels=configuredPanels(cfg);const idx=panelIndexById(panelId,cfg);if(idx<0)return;panels[idx]={...panels[idx],enabled};const fallback=enabled?panelId:((ACTIVE_PANEL_ID===panelId?(panels.find(p=>p.id!==panelId&&p.enabled!==false)||panels.find(p=>p.id!==panelId)||{}).id:ACTIVE_PANEL_ID)||"");upsertPanels(panels,fallback);renderWorkspaceFields();head();draw();await persistConfig(enabled?"面板已启用":"面板已停用")});
document.getElementById("btnSelectAll").onclick=()=>{for(const r of frows())SEL.add(r.row_key);draw()};
document.getElementById("btnSelectNone").onclick=()=>{SEL.clear();draw()};
document.getElementById("btnRefreshTop").onclick=()=>run("refresh");
document.getElementById("btnCheck401").onclick=()=>run("check_401");
document.getElementById("btnCheckQuota").onclick=()=>run("check_quota");
document.getElementById("btnCheckAll").onclick=()=>run("check_all");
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
document.getElementById("btnSaveConfig").onclick=async()=>{const panel=currentPanel();await persistConfig(()=>buildAutoSettingsMessage((panel&&panel.id)||""))};
document.getElementById("btnExportCredentialIssue").onclick=async()=>{await export401Review("credential_issue")};
document.getElementById("btnExportDeactivated").onclick=async()=>{await export401Review("deactivated")};
document.getElementById("btnHelp").onclick=()=>document.getElementById("helpMask").style.display="flex";
document.getElementById("btnHelpClose").onclick=()=>document.getElementById("helpMask").style.display="none";
document.getElementById("helpMask").onclick=e=>{if(e.target.id==="helpMask")e.target.style.display="none"};
document.getElementById("btnLoginClear").onclick=()=>{document.getElementById("loginUser").value="";document.getElementById("loginPass").value="";const otp=document.getElementById("loginOtp");if(otp)otp.value="";document.getElementById("loginErr").textContent=""};
document.getElementById("btnDoLogin").onclick=async()=>{try{const username=(document.getElementById("loginUser").value||"").trim();const password=document.getElementById("loginPass").value||"";const otpCode=((document.getElementById("loginOtp")||{}).value||"").trim();if(!username||!password){document.getElementById("loginErr").textContent="请输入账号和密码";return}if(AUTH.otp_required&&!otpCode){document.getElementById("loginErr").textContent=`请输入 ${AUTH.otp_digits||6} 位动态码`;return}await j("/api/auth/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username,password,otp_code:otpCode})});document.getElementById("loginPass").value="";if(document.getElementById("loginOtp"))document.getElementById("loginOtp").value="";await loadAuthState();const d=await j("/api/state");sync(d.state||d)}catch(e){document.getElementById("loginErr").textContent=e.message||"登录失败"}};
document.getElementById("btnLogout").onclick=async()=>{try{await j("/api/auth/logout",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"})}catch(_){}showLogin("已退出登录")};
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
    auth = AuthManager(state.conf, ns["CONFIG_PATH"], state._save)
    BaseHTTPRequestHandler = ns["BaseHTTPRequestHandler"]
    ThreadingHTTPServer = ns["ThreadingHTTPServer"]

    def sync_auth_runtime():
        auth.refresh(state.conf, config_exists=os.path.exists(str(ns["CONFIG_PATH"])))

    def action(payload):
        payload = payload or {}
        state.update_conf(payload.get("config") or {})
        sync_auth_runtime()
        a = str(payload.get("action") or "state").strip().lower()
        names = payload.get("selected_rows")
        if names is None:
            names = payload.get("selected_names")
        panel_id = str(payload.get("active_panel_id") or payload.get("panel_id") or "").strip()
        if a == "state":
            return {"ok": True, "message": "ok", "state": state.snapshot()}
        if a == "refresh":
            d = state.refresh(panel_id=panel_id or None)
            return {"ok": True, "message": f"刷新完成: {d.get('loaded', 0)} 条", "state": state.snapshot(), "data": d}
        if a == "check_401":
            d = state.check401(names, panel_id=panel_id or None)
            return {"ok": True, "message": f"401检测完成: 检测={d.get('checked', 0)} 无效={d.get('invalid_401', 0)}", "state": state.snapshot(), "data": d}
        if a == "check_quota":
            d = state.check_quota(names, panel_id=panel_id or None)
            return {"ok": True, "message": f"额度检测完成: 检测={d.get('checked', 0)} 异常={d.get('invalid_quota', 0)}", "state": state.snapshot(), "data": d}
        if a == "check_all":
            d = state.check_all(names, panel_id=panel_id or None)
            return {"ok": True, "message": f"联合检测完成: 检测={d.get('checked', 0)} 401={d.get('invalid_401', 0)} 额度={d.get('invalid_quota', 0)}", "state": state.snapshot(), "data": d}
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
            return {"ok": True, "message": "自动巡检已启动" if d.get("started") else "自动巡检已在运行", "state": state.snapshot(), "data": d}
        if a == "auto_stop":
            d = state.auto_stop_now()
            return {"ok": True, "message": "自动巡检已停止", "state": state.snapshot(), "data": d}
        if a == "auto_status":
            return {"ok": True, "message": "ok", "state": state.snapshot()}
        raise RuntimeError(f"unsupported action: {a}")

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, payload, ct="application/json; charset=utf-8", extra_headers=None):
            if isinstance(payload, (dict, list)):
                data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            elif isinstance(payload, str):
                data = payload.encode("utf-8")
            else:
                data = b""
            self.send_response(code)
            self.send_header("Content-Type", ct)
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
            if self.path == "/":
                self._send(200, WEB_PAGE, ct="text/html; charset=utf-8"); return
            if self.path.startswith("/api/auth/state"):
                sync_auth_runtime(); self._send(200, auth.auth_state(self.headers)); return
            if self.path.startswith("/api/review-401-export"):
                if self._need_auth():
                    self._send(401, {"ok": False, "error": "unauthorized"}); return
                parsed = urlsplit(self.path)
                query = parse_qs(parsed.query)
                panel_id = str((query.get("panel_id") or [""])[0] or "").strip()
                reason_kind = str((query.get("reason_kind") or [""])[0] or "").strip()
                payload = state.review_401_export_payload(panel_id=panel_id or None, reason_kind=reason_kind or None)
                panel_part = _panel_slug(payload.get("panel_id") or "all-panels") or "all-panels"
                reason_part = _panel_slug(payload.get("reason_kind") or "all") or "all"
                filename = f"review-401-{panel_part}-{reason_part}.json"
                self._send(200, payload, extra_headers=[("Content-Disposition", f"attachment; filename=\"{filename}\"")]); return
            if self.path.startswith("/api/progress"):
                if self._need_auth():
                    self._send(401, {"ok": False, "error": "unauthorized"}); return
                self._send(200, {"ok": True, "progress": state.progress_snapshot()}); return
            if self.path.startswith("/api/state"):
                if self._need_auth():
                    self._send(401, {"ok": False, "error": "unauthorized"}); return
                self._send(200, {"ok": True, "state": state.snapshot()}); return
            self._send(404, {"ok": False, "error": "not found"})

        def do_POST(self):
            if self.path == "/api/auth/login":
                sync_auth_runtime()
                body = self._read_json()
                ret = auth.login(body.get("username"), body.get("password"), body.get("otp_code"))
                if not ret.get("ok"):
                    self._send(401, {"ok": False, "error": ret.get("error") or "登录失败", **auth.auth_state(self.headers)}); return
                token = str(ret.get("token") or "")
                secure_cookie = auth.request_is_secure(self.headers)
                self._send(200, {"ok": True, "message": "登录成功", **auth.auth_state(self.headers)},
                           extra_headers=[("Set-Cookie", auth.cookie_header(token, secure=secure_cookie))] if token else None); return
            if self.path == "/api/auth/logout":
                auth.logout(self.headers)
                self._send(200, {"ok": True, "message": "已退出"},
                           extra_headers=[("Set-Cookie", auth.cookie_header("", secure=auth.request_is_secure(self.headers)))]); return
            if self.path != "/api/run":
                self._send(404, {"ok": False, "error": "not found"}); return
            if self._need_auth():
                self._send(401, {"ok": False, "error": "unauthorized"}); return
            try:
                self._send(200, action(self._read_json()))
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
            state.auto_stop_now()
        except Exception:
            pass
        httpd.server_close()
