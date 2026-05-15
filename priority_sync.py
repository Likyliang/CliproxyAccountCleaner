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
PRIORITY_GROUP_ORDER = list(DAY_BUCKETS) + ["reset_at_missing", "quota_exhausted", "invalid_401"]
PRIORITY_GROUP_RANK = {group: index for index, group in enumerate(PRIORITY_GROUP_ORDER)}
HEALTHY_DAY_BASE = 10_000_000
HEALTHY_DAY_STEP = 100_000
RESET_MISSING_PRIORITY = HEALTHY_DAY_BASE - (len(DAY_BUCKETS) * HEALTHY_DAY_STEP)
# 额度耗尽账号必须沉到底部；不要和正常 D 桶只差一档，否则在高并发/高冷却场景下仍会频繁被选中。
QUOTA_PRIORITY = 1_000
PRIORITY_DETAIL_MAX_OFFSET = HEALTHY_DAY_STEP - 1
SECONDS_PER_DAY = 24 * 60 * 60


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

    @property
    def needs_priority_update(self) -> bool:
        if self.classification in {"reset_at_missing", "invalid_401"}:
            return False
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
        group = item.priority_group or ""
        if group in counts:
            counts[group] += 1
    return counts


def format_priority_group_counts(counts: dict) -> str:
    parts = [f"{bucket.upper()}={int(counts.get(bucket) or 0)}" for bucket in DAY_BUCKETS]
    parts.append(f"缺重置={int(counts.get('reset_at_missing') or 0)}")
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


def classify_row(row: dict, review_401: Dict[Tuple[str, str], dict], disabled_reasons: Dict[Tuple[str, str], dict]) -> Tuple[str, Optional[int], str]:
    panel_id = str(row.get("panel_id") or "").strip()
    name = str(row.get("name") or "").strip()
    key = (panel_id, name)
    reason = ""
    review_entry = review_401.get(key)
    disabled_entry = disabled_reasons.get(key)
    status_key = str(row.get("status_key") or "").strip()

    if review_entry or str(row.get("invalid_401_kind") or "").strip() or status_key == "invalid_401":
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


def assign_priorities(records: List[CredentialPlan]) -> None:
    now_dt = datetime.now(SHANGHAI_TZ)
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
            item.desired_priority = priority_for_group(item.priority_group) - healthy_priority_offset(item)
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
    panel_defs = {}
    for panel in (config.get("panels") or []):
        panel_id = str(panel.get("id") or "").strip()
        if panel_id:
            panel_priority_biases = dict(root_priority_biases)
            panel_priority_biases.update(normalize_priority_biases(panel.get("priority_biases")))
            panel_defs[panel_id] = {
                "name": str(panel.get("name") or panel_id).strip(),
                "base_url": str(panel.get("base_url") or "").strip(),
                "token": str(panel.get("token") or panel.get("cpa_password") or "").strip(),
                "priority_biases": panel_priority_biases,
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

    plans_by_panel: Dict[str, List[CredentialPlan]] = defaultdict(list)
    for row in rows:
        panel_id = str(row.get("panel_id") or "").strip()
        name = str(row.get("name") or "").strip()
        if panel_id not in panel_defs or not name:
            continue
        remote = remote_auths.get((panel_id, name))
        if remote is None:
            continue
        classification, reset_at, reason = classify_row(row, review_401, disabled_reasons)
        current_disabled = bool(remote.get("disabled"))
        desired_disabled = classification == "invalid_401"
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
            )
        )

    final_plans: List[CredentialPlan] = []
    summary = {}
    for panel_id, records in plans_by_panel.items():
        assign_priorities(records)
        group_counts = collect_priority_group_counts(records)
        summary[panel_id] = {
            "panel_name": panel_defs[panel_id]["name"],
            "total": len(records),
            "healthy_known_reset": sum(1 for item in records if item.classification == "healthy_known_reset"),
            "reset_at_missing": sum(1 for item in records if item.classification == "reset_at_missing"),
            "quota_exhausted": sum(1 for item in records if item.classification == "quota_exhausted"),
            "invalid_401": sum(1 for item in records if item.classification == "invalid_401"),
            "priority_groups": group_counts,
        }
        final_plans.extend(records)

    return final_plans, summary


def group_plans(plans: List[CredentialPlan]) -> Dict[str, List[CredentialPlan]]:
    grouped: Dict[str, List[CredentialPlan]] = defaultdict(list)
    for item in plans:
        grouped[item.panel_id].append(item)
    return grouped


def sync_priority_plan_to_db(config_path: Path, plan: List[CredentialPlan], applied: bool = False) -> None:
    db = CredentialDB(credential_db_path(config_path))
    applied_at = int(time.time()) if applied else None
    try:
        payload = []
        for item in plan:
            current_priority = item.current_priority
            if applied and item.classification not in {"reset_at_missing", "invalid_401"}:
                current_priority = item.desired_priority
            payload.append(
                {
                    "panel_id": item.panel_id,
                    "panel_name": item.panel_name,
                    "name": item.name,
                    "priority_current": current_priority,
                    "priority_desired": item.desired_priority,
                    "priority_group": item.priority_group,
                    "last_priority_applied_at": applied_at if applied and item.classification not in {"reset_at_missing", "invalid_401"} else None,
                }
            )
        db.update_priority_records(payload, applied_at=applied_at)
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


def apply_plan(config: dict, cpamanager_base: str, plan: List[CredentialPlan], only_panel: Optional[str]) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
    grouped = group_plans(plan)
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
        for item in grouped.get(panel_id, []):
            if not item.needs_change:
                continue
            raw_text = client.download_auth_file(item.name)
            backup_path = backup_path_for(stamp, panel_id, item.name)
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            backup_path.write_text(raw_text, encoding="utf-8")
            os.chmod(backup_path, 0o600)
            item.current_priority = parse_priority_from_json(raw_text)
            raw_desired = raw_text
            if item.needs_priority_update:
                raw_desired = rewrite_priority_only(raw_text, item.desired_priority)
                client.upload_auth_file(item.name, raw_desired)
                verify_text = client.download_auth_file(item.name)
                if sha256_text(verify_text) != sha256_text(raw_desired):
                    raise SyncError(f"priority 写回校验失败: panel={panel_id} name={item.name}")
            if item.needs_status_update:
                client.patch_status(item.name, item.desired_disabled)
            panel_entries.append(
                {
                    "name": item.name,
                    "account": item.account,
                    "classification": item.classification,
                    "priority_group": item.priority_group,
                    "reset_at": item.current_reset_at,
                    "priority_bias": item.priority_bias,
                    "reason": item.reason,
                    "backup_file": str(backup_path),
                    "backup_sha256": sha256_text(raw_text),
                    "current_disabled": item.current_disabled,
                    "desired_disabled": item.desired_disabled,
                    "current_priority": item.current_priority,
                    "desired_priority": item.desired_priority,
                }
            )
        manifest["panels"][panel_id] = {
            "panel_name": panel_name,
            "base_url": base_url,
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
            if item.classification in {"reset_at_missing", "invalid_401"}:
                continue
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
                stamp = apply_plan(config, args.cpamanager_base, filtered_plan, only_panel)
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
    stamp = apply_plan(config, args.cpamanager_base, filtered_plan, only_panel)
    sync_priority_plan_to_db(Path(args.config), filtered_plan, applied=True)
    print(f"apply completed: backup_stamp={stamp}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SyncError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
