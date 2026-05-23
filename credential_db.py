#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Dict, Iterable, List, Optional


SCHEMA_VERSION = 2
PRIORITY_GROUPS = ("d0", "d1", "d2", "d3", "d4", "d5", "d6", "reset_at_missing", "quota_exhausted", "invalid_401")
DISCOVERY_RESET_MISSING_PRIORITY = 10_000_000 - (len([g for g in PRIORITY_GROUPS if g.startswith("d")]) * 100_000)


def data_dir_path(config_path=None) -> Path:
    override = str(os.environ.get("CLIPROXY_DATA_DIR") or "").strip()
    if override:
        path = Path(override).expanduser()
        path.mkdir(parents=True, exist_ok=True)
        return path
    shared_dir = Path("/data")
    if shared_dir.is_dir() and os.access(shared_dir, os.W_OK):
        return shared_dir
    if config_path is None:
        base = Path(__file__).resolve().parent
    else:
        base = Path(config_path).expanduser().resolve().parent
    path = base / "data"
    path.mkdir(parents=True, exist_ok=True)
    return path


def credential_db_path(config_path) -> Path:
    override = str(os.environ.get("CLIPROXY_CREDENTIAL_DB_PATH") or "").strip()
    if override:
        return Path(override).expanduser()
    return data_dir_path(config_path) / "credential_state.db"


class CredentialDB:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.path), timeout=30.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=30000")
            self._conn.execute("PRAGMA foreign_keys=ON")
        self._ensure_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS db_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS credential_state (
                    panel_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    panel_name TEXT NOT NULL DEFAULT '',
                    account TEXT NOT NULL DEFAULT '',
                    auth_index TEXT NOT NULL DEFAULT '',
                    provider TEXT NOT NULL DEFAULT '',
                    credential_type TEXT NOT NULL DEFAULT '',
                    present_remote INTEGER NOT NULL DEFAULT 1,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    standby INTEGER NOT NULL DEFAULT 0,
                    status_key TEXT NOT NULL DEFAULT '',
                    status_text TEXT NOT NULL DEFAULT '',
                    usage_text TEXT NOT NULL DEFAULT '',
                    invalid_401 INTEGER NOT NULL DEFAULT 0,
                    invalid_401_kind TEXT NOT NULL DEFAULT '',
                    invalid_401_label TEXT NOT NULL DEFAULT '',
                    quota_exhausted INTEGER NOT NULL DEFAULT 0,
                    usage_missing INTEGER NOT NULL DEFAULT 0,
                    used_percent REAL,
                    primary_used_percent REAL,
                    individual_used_percent REAL,
                    primary_reset_at INTEGER NOT NULL DEFAULT 0,
                    individual_reset_at INTEGER NOT NULL DEFAULT 0,
                    quota_source TEXT NOT NULL DEFAULT '',
                    reset_at INTEGER NOT NULL DEFAULT 0,
                    check_error TEXT NOT NULL DEFAULT '',
                    disabled_reason_source TEXT NOT NULL DEFAULT '',
                    disabled_reason_kind TEXT NOT NULL DEFAULT '',
                    disabled_reason_label TEXT NOT NULL DEFAULT '',
                    disabled_reason_detail TEXT NOT NULL DEFAULT '',
                    disabled_at INTEGER NOT NULL DEFAULT 0,
                    priority_current INTEGER,
                    priority_desired INTEGER,
                    priority_group TEXT NOT NULL DEFAULT '',
                    first_seen_at INTEGER NOT NULL DEFAULT 0,
                    last_seen_at INTEGER NOT NULL DEFAULT 0,
                    last_state_sync_at INTEGER NOT NULL DEFAULT 0,
                    last_401_check_at INTEGER NOT NULL DEFAULT 0,
                    last_quota_check_at INTEGER NOT NULL DEFAULT 0,
                    last_priority_applied_at INTEGER NOT NULL DEFAULT 0,
                    discovery_injected_at INTEGER NOT NULL DEFAULT 0,
                    discovery_cooldown_days INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (panel_id, name)
                );

                CREATE TABLE IF NOT EXISTS credential_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    panel_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    event_source TEXT NOT NULL DEFAULT '',
                    status_key TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    created_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_credential_state_panel_present
                    ON credential_state(panel_id, present_remote);
                CREATE INDEX IF NOT EXISTS idx_credential_state_panel_status
                    ON credential_state(panel_id, status_key);
                CREATE INDEX IF NOT EXISTS idx_credential_state_panel_priority
                    ON credential_state(panel_id, priority_group, priority_desired);
                CREATE INDEX IF NOT EXISTS idx_credential_state_panel_401
                    ON credential_state(panel_id, invalid_401);
                CREATE INDEX IF NOT EXISTS idx_credential_state_panel_quota
                    ON credential_state(panel_id, quota_exhausted);
                CREATE INDEX IF NOT EXISTS idx_credential_events_panel_name
                    ON credential_events(panel_id, name, created_at);
                """
            )
            columns = {
                str(row["name"]): True
                for row in self._conn.execute("PRAGMA table_info(credential_state)").fetchall()
            }
            if "primary_reset_at" not in columns:
                self._conn.execute("ALTER TABLE credential_state ADD COLUMN primary_reset_at INTEGER NOT NULL DEFAULT 0")
            if "individual_reset_at" not in columns:
                self._conn.execute("ALTER TABLE credential_state ADD COLUMN individual_reset_at INTEGER NOT NULL DEFAULT 0")
            if "discovery_injected_at" not in columns:
                self._conn.execute("ALTER TABLE credential_state ADD COLUMN discovery_injected_at INTEGER NOT NULL DEFAULT 0")
            if "discovery_cooldown_days" not in columns:
                self._conn.execute("ALTER TABLE credential_state ADD COLUMN discovery_cooldown_days INTEGER NOT NULL DEFAULT 0")
            self._conn.execute(
                """
                UPDATE credential_state
                SET discovery_injected_at = COALESCE(
                        NULLIF(last_priority_applied_at, 0),
                        NULLIF(updated_at, 0),
                        CAST(strftime('%s','now') AS INTEGER)
                    ),
                    discovery_cooldown_days = COALESCE(discovery_cooldown_days, 0)
                WHERE discovery_injected_at = 0
                  AND priority_group = 'reset_at_missing'
                  AND COALESCE(priority_desired, 0) > ?
                """,
                (DISCOVERY_RESET_MISSING_PRIORITY,),
            )
            self._conn.execute(
                """
                INSERT INTO db_meta(key, value)
                VALUES('schema_version', ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                (str(SCHEMA_VERSION),),
            )

    @staticmethod
    def _to_int(value, default: int = 0) -> int:
        try:
            return int(value)
        except Exception:
            return int(default)

    @staticmethod
    def _to_bool_int(value) -> int:
        return 1 if bool(value) else 0

    @staticmethod
    def _to_float(value):
        if value in ("", None):
            return None
        try:
            return float(value)
        except Exception:
            return None

    def _normalize_state_record(self, record: dict, now_ts: int) -> dict:
        return {
            "panel_id": str(record.get("panel_id") or "").strip(),
            "name": str(record.get("name") or "").strip(),
            "panel_name": str(record.get("panel_name") or "").strip(),
            "account": str(record.get("account") or "").strip(),
            "auth_index": str(record.get("auth_index") or "").strip(),
            "provider": str(record.get("provider") or "").strip(),
            "credential_type": str(record.get("credential_type") or "").strip(),
            "present_remote": self._to_bool_int(record.get("present_remote", True)),
            "enabled": self._to_bool_int(record.get("enabled")),
            "standby": self._to_bool_int(record.get("standby")),
            "status_key": str(record.get("status_key") or "").strip(),
            "status_text": str(record.get("status_text") or "").strip(),
            "usage_text": str(record.get("usage_text") or "").strip(),
            "invalid_401": self._to_bool_int(record.get("invalid_401")),
            "invalid_401_kind": str(record.get("invalid_401_kind") or "").strip(),
            "invalid_401_label": str(record.get("invalid_401_label") or "").strip(),
            "quota_exhausted": self._to_bool_int(record.get("quota_exhausted")),
            "usage_missing": self._to_bool_int(record.get("usage_missing")),
            "used_percent": self._to_float(record.get("used_percent")),
            "primary_used_percent": self._to_float(record.get("primary_used_percent")),
            "individual_used_percent": self._to_float(record.get("individual_used_percent")),
            "primary_reset_at": self._to_int(record.get("primary_reset_at"), 0),
            "individual_reset_at": self._to_int(record.get("individual_reset_at"), 0),
            "quota_source": str(record.get("quota_source") or "").strip(),
            "reset_at": self._to_int(record.get("reset_at"), 0),
            "check_error": str(record.get("check_error") or "").strip(),
            "disabled_reason_source": str(record.get("disabled_reason_source") or "").strip(),
            "disabled_reason_kind": str(record.get("disabled_reason_kind") or "").strip(),
            "disabled_reason_label": str(record.get("disabled_reason_label") or "").strip(),
            "disabled_reason_detail": str(record.get("disabled_reason_detail") or "").strip(),
            "disabled_at": self._to_int(record.get("disabled_at"), 0),
            "priority_current": self._to_int(record.get("priority_current")) if record.get("priority_current") is not None else None,
            "priority_desired": self._to_int(record.get("priority_desired")) if record.get("priority_desired") is not None else None,
            "priority_group": str(record.get("priority_group") or "").strip(),
            "first_seen_at": self._to_int(record.get("first_seen_at"), now_ts),
            "last_seen_at": self._to_int(record.get("last_seen_at"), now_ts),
            "last_state_sync_at": self._to_int(record.get("last_state_sync_at"), 0),
            "last_401_check_at": self._to_int(record.get("last_401_check_at"), 0),
            "last_quota_check_at": self._to_int(record.get("last_quota_check_at"), 0),
            "last_priority_applied_at": self._to_int(record.get("last_priority_applied_at"), 0),
            "created_at": self._to_int(record.get("created_at"), now_ts),
            "updated_at": self._to_int(record.get("updated_at"), now_ts),
        }

    def upsert_records(
        self,
        records: Iterable[dict],
        *,
        panel_id: str = "",
        seen_names: Optional[Iterable[str]] = None,
        synced_at: Optional[int] = None,
    ) -> None:
        now_ts = self._to_int(synced_at, int(time.time()))
        prepared = []
        for record in records or []:
            row = self._normalize_state_record(record, now_ts)
            if row["panel_id"] and row["name"]:
                prepared.append(row)
        if not prepared and not panel_id:
            return

        target_panel_id = str(panel_id or (prepared[0]["panel_id"] if prepared else "")).strip()
        seen = [str(name or "").strip() for name in (seen_names or []) if str(name or "").strip()]

        with self._lock, self._conn:
            existing_rows = {}
            if target_panel_id:
                cur = self._conn.execute(
                    "SELECT name, present_remote FROM credential_state WHERE panel_id = ?",
                    (target_panel_id,),
                )
                existing_rows = {
                    str(row["name"]): int(row["present_remote"] or 0)
                    for row in cur.fetchall()
                }

            if prepared:
                self._conn.executemany(
                    """
                    INSERT INTO credential_state (
                        panel_id, name, panel_name, account, auth_index, provider, credential_type,
                        present_remote, enabled, standby, status_key, status_text, usage_text,
                        invalid_401, invalid_401_kind, invalid_401_label, quota_exhausted, usage_missing,
                        used_percent, primary_used_percent, individual_used_percent, primary_reset_at, individual_reset_at, quota_source, reset_at,
                        check_error, disabled_reason_source, disabled_reason_kind, disabled_reason_label,
                        disabled_reason_detail, disabled_at, priority_current, priority_desired,
                        priority_group, first_seen_at, last_seen_at, last_state_sync_at,
                        last_401_check_at, last_quota_check_at, last_priority_applied_at,
                        created_at, updated_at
                    ) VALUES (
                        :panel_id, :name, :panel_name, :account, :auth_index, :provider, :credential_type,
                        :present_remote, :enabled, :standby, :status_key, :status_text, :usage_text,
                        :invalid_401, :invalid_401_kind, :invalid_401_label, :quota_exhausted, :usage_missing,
                        :used_percent, :primary_used_percent, :individual_used_percent, :primary_reset_at, :individual_reset_at, :quota_source, :reset_at,
                        :check_error, :disabled_reason_source, :disabled_reason_kind, :disabled_reason_label,
                        :disabled_reason_detail, :disabled_at, :priority_current, :priority_desired,
                        :priority_group, :first_seen_at, :last_seen_at, :last_state_sync_at,
                        :last_401_check_at, :last_quota_check_at, :last_priority_applied_at,
                        :created_at, :updated_at
                    )
                    ON CONFLICT(panel_id, name) DO UPDATE SET
                        panel_name = CASE WHEN excluded.panel_name <> '' THEN excluded.panel_name ELSE credential_state.panel_name END,
                        account = CASE WHEN excluded.account <> '' THEN excluded.account ELSE credential_state.account END,
                        auth_index = CASE WHEN excluded.auth_index <> '' THEN excluded.auth_index ELSE credential_state.auth_index END,
                        provider = CASE WHEN excluded.provider <> '' THEN excluded.provider ELSE credential_state.provider END,
                        credential_type = CASE WHEN excluded.credential_type <> '' THEN excluded.credential_type ELSE credential_state.credential_type END,
                        present_remote = excluded.present_remote,
                        enabled = excluded.enabled,
                        standby = excluded.standby,
                        status_key = excluded.status_key,
                        status_text = excluded.status_text,
                        usage_text = excluded.usage_text,
                        invalid_401 = excluded.invalid_401,
                        invalid_401_kind = excluded.invalid_401_kind,
                        invalid_401_label = excluded.invalid_401_label,
                        quota_exhausted = CASE
                            WHEN excluded.last_quota_check_at > 0 OR excluded.quota_exhausted = 1
                                THEN excluded.quota_exhausted
                            ELSE credential_state.quota_exhausted
                        END,
                        usage_missing = excluded.usage_missing,
                        used_percent = CASE
                            WHEN excluded.last_quota_check_at > 0 OR excluded.quota_exhausted = 1
                                THEN excluded.used_percent
                            ELSE credential_state.used_percent
                        END,
                        primary_used_percent = CASE
                            WHEN excluded.last_quota_check_at > 0 OR excluded.quota_exhausted = 1
                                THEN excluded.primary_used_percent
                            ELSE credential_state.primary_used_percent
                        END,
                        individual_used_percent = CASE
                            WHEN excluded.last_quota_check_at > 0 OR excluded.quota_exhausted = 1
                                THEN excluded.individual_used_percent
                            ELSE credential_state.individual_used_percent
                        END,
                        primary_reset_at = CASE
                            WHEN excluded.last_quota_check_at > 0 OR excluded.quota_exhausted = 1
                                THEN excluded.primary_reset_at
                            ELSE credential_state.primary_reset_at
                        END,
                        individual_reset_at = CASE
                            WHEN excluded.last_quota_check_at > 0 OR excluded.quota_exhausted = 1
                                THEN excluded.individual_reset_at
                            ELSE credential_state.individual_reset_at
                        END,
                        quota_source = CASE
                            WHEN excluded.last_quota_check_at > 0 OR excluded.quota_exhausted = 1
                                THEN excluded.quota_source
                            ELSE credential_state.quota_source
                        END,
                        reset_at = CASE
                            WHEN excluded.last_quota_check_at > 0 OR excluded.quota_exhausted = 1
                                THEN excluded.reset_at
                            ELSE credential_state.reset_at
                        END,
                        check_error = excluded.check_error,
                        disabled_reason_source = excluded.disabled_reason_source,
                        disabled_reason_kind = excluded.disabled_reason_kind,
                        disabled_reason_label = excluded.disabled_reason_label,
                        disabled_reason_detail = excluded.disabled_reason_detail,
                        disabled_at = excluded.disabled_at,
                        priority_current = COALESCE(excluded.priority_current, credential_state.priority_current),
                        priority_desired = COALESCE(excluded.priority_desired, credential_state.priority_desired),
                        priority_group = CASE WHEN excluded.priority_group <> '' THEN excluded.priority_group ELSE credential_state.priority_group END,
                        first_seen_at = CASE WHEN credential_state.first_seen_at > 0 THEN credential_state.first_seen_at ELSE excluded.first_seen_at END,
                        last_seen_at = CASE WHEN excluded.present_remote = 1 THEN excluded.last_seen_at ELSE credential_state.last_seen_at END,
                        last_state_sync_at = CASE
                            WHEN excluded.last_state_sync_at > 0
                                THEN excluded.last_state_sync_at
                            ELSE credential_state.last_state_sync_at
                        END,
                        last_401_check_at = CASE
                            WHEN excluded.last_401_check_at > 0
                                THEN excluded.last_401_check_at
                            ELSE credential_state.last_401_check_at
                        END,
                        last_quota_check_at = CASE
                            WHEN excluded.last_quota_check_at > 0
                                THEN excluded.last_quota_check_at
                            ELSE credential_state.last_quota_check_at
                        END,
                        last_priority_applied_at = CASE
                            WHEN excluded.last_priority_applied_at > 0
                                THEN excluded.last_priority_applied_at
                            ELSE credential_state.last_priority_applied_at
                        END,
                        created_at = CASE WHEN credential_state.created_at > 0 THEN credential_state.created_at ELSE excluded.created_at END,
                        updated_at = excluded.updated_at
                    """,
                    prepared,
                )

            if target_panel_id and seen_names is not None:
                missing = [
                    name
                    for name, present_remote in existing_rows.items()
                    if present_remote and name not in set(seen)
                ]
                if missing:
                    placeholders = ",".join("?" for _ in missing)
                    self._conn.execute(
                        f"""
                        UPDATE credential_state
                        SET present_remote = 0,
                            last_state_sync_at = ?,
                            updated_at = ?
                        WHERE panel_id = ?
                          AND present_remote = 1
                          AND name IN ({placeholders})
                        """,
                        (now_ts, now_ts, target_panel_id, *missing),
                    )

            events = []
            if target_panel_id and seen_names is not None:
                seen_set = set(seen)
                discovered = [name for name in seen if name not in existing_rows]
                reappeared = [name for name in seen if existing_rows.get(name, 1) == 0]
                missing = [
                    name
                    for name, present_remote in existing_rows.items()
                    if present_remote and name not in seen_set
                ]
                for name in discovered:
                    events.append({
                        "panel_id": target_panel_id,
                        "name": name,
                        "event_type": "discovered",
                        "event_source": "refresh",
                        "created_at": now_ts,
                    })
                for name in reappeared:
                    events.append({
                        "panel_id": target_panel_id,
                        "name": name,
                        "event_type": "remote_reappeared",
                        "event_source": "refresh",
                        "created_at": now_ts,
                    })
                for name in missing:
                    events.append({
                        "panel_id": target_panel_id,
                        "name": name,
                        "event_type": "remote_missing",
                        "event_source": "refresh",
                        "created_at": now_ts,
                    })
            if events:
                self._append_events_unlocked(events)

    def update_priority_records(self, records: Iterable[dict], *, applied_at: Optional[int] = None) -> None:
        now_ts = self._to_int(applied_at, int(time.time()))
        prepared = []
        for record in records or []:
            panel_id = str(record.get("panel_id") or "").strip()
            name = str(record.get("name") or "").strip()
            if not panel_id or not name:
                continue
            prepared.append(
                {
                    "panel_id": panel_id,
                    "name": name,
                    "panel_name": str(record.get("panel_name") or "").strip(),
                    "priority_current": self._to_int(record.get("priority_current")) if record.get("priority_current") is not None else None,
                    "priority_desired": self._to_int(record.get("priority_desired")) if record.get("priority_desired") is not None else None,
                    "priority_group": str(record.get("priority_group") or "").strip(),
                    "last_priority_applied_at": self._to_int(record.get("last_priority_applied_at"), 0),
                    "discovery_injected_at": self._to_int(record.get("discovery_injected_at"), 0),
                    "discovery_cooldown_days": max(0, self._to_int(record.get("discovery_cooldown_days"), 0)),
                    "has_discovery_injected_at": 1 if "discovery_injected_at" in record else 0,
                    "has_discovery_cooldown_days": 1 if "discovery_cooldown_days" in record else 0,
                    "created_at": now_ts,
                    "updated_at": now_ts,
                }
            )
        if not prepared:
            return
        with self._lock, self._conn:
            self._conn.executemany(
                """
                INSERT INTO credential_state (
                    panel_id, name, panel_name, priority_current, priority_desired,
                    priority_group, last_priority_applied_at, discovery_injected_at,
                    discovery_cooldown_days, created_at, updated_at
                ) VALUES (
                    :panel_id, :name, :panel_name, :priority_current, :priority_desired,
                    :priority_group, :last_priority_applied_at, :discovery_injected_at,
                    :discovery_cooldown_days, :created_at, :updated_at
                )
                ON CONFLICT(panel_id, name) DO UPDATE SET
                    panel_name = CASE WHEN excluded.panel_name <> '' THEN excluded.panel_name ELSE credential_state.panel_name END,
                    priority_current = COALESCE(excluded.priority_current, credential_state.priority_current),
                    priority_desired = COALESCE(excluded.priority_desired, credential_state.priority_desired),
                    priority_group = CASE WHEN excluded.priority_group <> '' THEN excluded.priority_group ELSE credential_state.priority_group END,
                    last_priority_applied_at = CASE
                        WHEN excluded.last_priority_applied_at > 0
                            THEN excluded.last_priority_applied_at
                        ELSE credential_state.last_priority_applied_at
                    END,
                    discovery_injected_at = CASE
                        WHEN :has_discovery_injected_at = 1 THEN
                            CASE
                                WHEN excluded.discovery_injected_at > 0 AND credential_state.discovery_injected_at > 0
                                    THEN credential_state.discovery_injected_at
                                ELSE excluded.discovery_injected_at
                            END
                        ELSE credential_state.discovery_injected_at
                    END,
                    discovery_cooldown_days = CASE
                        WHEN :has_discovery_cooldown_days = 1
                            THEN excluded.discovery_cooldown_days
                        WHEN :has_discovery_injected_at = 1 AND excluded.discovery_injected_at <= 0
                            THEN 0
                        ELSE credential_state.discovery_cooldown_days
                    END,
                    updated_at = excluded.updated_at
                """,
                prepared,
            )

    def append_events(self, events: Iterable[dict]) -> None:
        prepared = []
        now_ts = int(time.time())
        for event in events or []:
            panel_id = str(event.get("panel_id") or "").strip()
            name = str(event.get("name") or "").strip()
            event_type = str(event.get("event_type") or "").strip()
            if not panel_id or not name or not event_type:
                continue
            payload = event.get("payload")
            prepared.append(
                {
                    "panel_id": panel_id,
                    "name": name,
                    "event_type": event_type,
                    "event_source": str(event.get("event_source") or "").strip(),
                    "status_key": str(event.get("status_key") or "").strip(),
                    "payload_json": json.dumps(payload if isinstance(payload, dict) else {}, ensure_ascii=False),
                    "created_at": self._to_int(event.get("created_at"), now_ts),
                }
            )
        if not prepared:
            return
        with self._lock, self._conn:
            self._append_events_unlocked(prepared)

    def event_counts_since(
        self,
        panel_id: str,
        names: Iterable[str],
        event_type: str,
        *,
        since_ts: int = 0,
    ) -> Dict[str, int]:
        target_panel_id = str(panel_id or "").strip()
        selected = sorted({str(name or "").strip() for name in (names or []) if str(name or "").strip()})
        event_type = str(event_type or "").strip()
        since_ts = self._to_int(since_ts, 0)
        if not target_panel_id or not selected or not event_type:
            return {}
        out: Dict[str, int] = {}
        with self._lock:
            for offset in range(0, len(selected), 500):
                chunk = selected[offset:offset + 500]
                placeholders = ",".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"""
                    SELECT name, COUNT(*) AS total
                    FROM credential_events
                    WHERE panel_id = ?
                      AND event_type = ?
                      AND created_at >= ?
                      AND name IN ({placeholders})
                    GROUP BY name
                    """,
                    [target_panel_id, event_type, since_ts, *chunk],
                ).fetchall()
                for row in rows:
                    out[str(row["name"])] = int(row["total"] or 0)
        return out

    def mark_remote_missing(
        self,
        panel_id: str,
        names: Iterable[str],
        *,
        status_key: str = "missing_remote",
        status_text: str = "missing_remote",
        updated_at: Optional[int] = None,
    ) -> None:
        target_panel_id = str(panel_id or "").strip()
        selected = sorted({str(name or "").strip() for name in (names or []) if str(name or "").strip()})
        if not target_panel_id or not selected:
            return
        now_ts = self._to_int(updated_at, int(time.time()))
        placeholders = ",".join("?" for _ in selected)
        with self._lock, self._conn:
            self._conn.execute(
                f"""
                UPDATE credential_state
                   SET present_remote = 0,
                       enabled = 0,
                       standby = 0,
                       invalid_401 = 0,
                       invalid_401_kind = '',
                       invalid_401_label = '',
                       check_error = '',
                       disabled_reason_source = '',
                       disabled_reason_kind = '',
                       disabled_reason_label = '',
                       disabled_reason_detail = '',
                       disabled_at = 0,
                       status_key = ?,
                       status_text = ?,
                       last_state_sync_at = ?,
                       updated_at = ?
                 WHERE panel_id = ?
                   AND name IN ({placeholders})
                """,
                (
                    str(status_key or "").strip(),
                    str(status_text or status_key or "").strip(),
                    now_ts,
                    now_ts,
                    target_panel_id,
                    *selected,
                ),
            )

    def _append_events_unlocked(self, events: Iterable[dict]) -> None:
        prepared = []
        now_ts = int(time.time())
        for event in events or []:
            panel_id = str(event.get("panel_id") or "").strip()
            name = str(event.get("name") or "").strip()
            event_type = str(event.get("event_type") or "").strip()
            if not panel_id or not name or not event_type:
                continue
            payload_json = event.get("payload_json")
            if not isinstance(payload_json, str):
                payload_json = json.dumps(event.get("payload") if isinstance(event.get("payload"), dict) else {}, ensure_ascii=False)
            prepared.append(
                {
                    "panel_id": panel_id,
                    "name": name,
                    "event_type": event_type,
                    "event_source": str(event.get("event_source") or "").strip(),
                    "status_key": str(event.get("status_key") or "").strip(),
                    "payload_json": payload_json,
                    "created_at": self._to_int(event.get("created_at"), now_ts),
                }
            )
        if not prepared:
            return
        self._conn.executemany(
            """
            INSERT INTO credential_events(
                panel_id, name, event_type, event_source, status_key, payload_json, created_at
            ) VALUES (
                :panel_id, :name, :event_type, :event_source, :status_key, :payload_json, :created_at
            )
            """,
            prepared,
        )

    def summary(self, panel_id: str = "") -> dict:
        args = []
        where = ""
        if str(panel_id or "").strip():
            where = "WHERE panel_id = ?"
            args.append(str(panel_id).strip())
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN present_remote = 1 THEN 1 ELSE 0 END) AS present_remote,
                    SUM(CASE WHEN present_remote = 0 THEN 1 ELSE 0 END) AS missing_remote,
                    SUM(CASE WHEN present_remote = 1 AND enabled = 1 THEN 1 ELSE 0 END) AS enabled,
                    SUM(CASE WHEN present_remote = 1 AND standby = 1 THEN 1 ELSE 0 END) AS standby,
                    SUM(CASE WHEN present_remote = 1 AND invalid_401 = 1 THEN 1 ELSE 0 END) AS invalid_401,
                    SUM(CASE WHEN present_remote = 1 AND quota_exhausted = 1 THEN 1 ELSE 0 END) AS quota_exhausted,
                    SUM(CASE WHEN present_remote = 1 AND usage_missing = 1 THEN 1 ELSE 0 END) AS usage_missing
                FROM credential_state
                {where}
                """,
                args,
            ).fetchone()
            panel_count = self._conn.execute(
                f"SELECT COUNT(DISTINCT panel_id) AS panels FROM credential_state {where}",
                args,
            ).fetchone()
        return {
            "db_path": str(self.path),
            "total": int((row["total"] or 0) if row else 0),
            "present_remote": int((row["present_remote"] or 0) if row else 0),
            "missing_remote": int((row["missing_remote"] or 0) if row else 0),
            "enabled": int((row["enabled"] or 0) if row else 0),
            "standby": int((row["standby"] or 0) if row else 0),
            "invalid_401": int((row["invalid_401"] or 0) if row else 0),
            "quota_exhausted": int((row["quota_exhausted"] or 0) if row else 0),
            "usage_missing": int((row["usage_missing"] or 0) if row else 0),
            "panels": int((panel_count["panels"] or 0) if panel_count else 0),
        }

    def state_map(self, panel_id: str, names: Optional[Iterable[str]] = None) -> Dict[str, dict]:
        panel_id = str(panel_id or "").strip()
        if not panel_id:
            return {}
        args: List[object] = [panel_id]
        where = "WHERE panel_id = ?"
        if names:
            normalized = [str(name or "").strip() for name in names if str(name or "").strip()]
            if normalized:
                placeholders = ",".join("?" for _ in normalized)
                where += f" AND name IN ({placeholders})"
                args.extend(normalized)
        with self._lock:
            rows = self._conn.execute(
                f"""
                    SELECT panel_id, name, panel_name, account, auth_index, provider, credential_type,
                       present_remote, enabled, standby, status_key, status_text, usage_text,
                       invalid_401, invalid_401_kind, invalid_401_label, quota_exhausted,
                       usage_missing, reset_at, primary_reset_at, individual_reset_at, quota_source,
                       used_percent, primary_used_percent, individual_used_percent,
                       check_error, disabled_reason_source, disabled_reason_kind, disabled_reason_label,
                       disabled_reason_detail, disabled_at,
                       priority_current, priority_desired, priority_group,
                       first_seen_at, last_seen_at, last_state_sync_at,
                       last_401_check_at, last_quota_check_at, last_priority_applied_at,
                       discovery_injected_at, discovery_cooldown_days,
                       created_at, updated_at
                FROM credential_state
                {where}
                """,
                args,
            ).fetchall()
        return {str(row["name"]): dict(row) for row in rows}

    def priority_group_counts(self, panel_id: str = "") -> Dict[str, object]:
        args: List[object] = []
        where = "WHERE present_remote = 1"
        if str(panel_id or "").strip():
            where += " AND panel_id = ?"
            args.append(str(panel_id).strip())
        counts = {group: 0 for group in PRIORITY_GROUPS}
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT priority_group, COUNT(*) AS total
                FROM credential_state
                {where}
                GROUP BY priority_group
                """,
                args,
            ).fetchall()
        for row in rows:
            group = str(row["priority_group"] or "").strip()
            if group in counts:
                counts[group] = int(row["total"] or 0)
        counts["tracked"] = sum(int(counts[group]) for group in PRIORITY_GROUPS)
        return counts

    def quota_summary(self, panel_id: str = "", *, now_ts: Optional[int] = None, grace_seconds: int = 60) -> dict:
        now_ts = self._to_int(now_ts, int(time.time()))
        args: List[object] = []
        where = "WHERE present_remote = 1 AND invalid_401 = 0"
        if str(panel_id or "").strip():
            where += " AND panel_id = ?"
            args.append(str(panel_id).strip())
        with self._lock:
            row = self._conn.execute(
                f"""
                SELECT
                    SUM(CASE WHEN quota_exhausted = 1 THEN 1 ELSE 0 END) AS quota_exhausted,
                    SUM(CASE WHEN quota_exhausted = 1 AND reset_at > 0 THEN 1 ELSE 0 END) AS reset_known,
                    SUM(CASE WHEN quota_exhausted = 1 AND standby = 1 THEN 1 ELSE 0 END) AS standby_quota,
                    SUM(CASE WHEN quota_exhausted = 1 AND reset_at > 0 AND (reset_at + ?) <= ? THEN 1 ELSE 0 END) AS due_now,
                    MIN(CASE WHEN quota_exhausted = 1 AND reset_at > 0 THEN reset_at ELSE NULL END) AS next_reset_at,
                    MIN(CASE WHEN quota_exhausted = 1 AND reset_at > 0 AND (reset_at + ?) > ? THEN (reset_at + ?) ELSE NULL END) AS next_recovery_at
                FROM credential_state
                {where}
                """,
                [grace_seconds, now_ts, grace_seconds, now_ts, grace_seconds, *args],
            ).fetchone()
        return {
            "invalid_quota": int((row["quota_exhausted"] or 0) if row else 0),
            "pending_recovery": int((row["reset_known"] or 0) if row else 0),
            "reset_known": int((row["reset_known"] or 0) if row else 0),
            "due_now": int((row["due_now"] or 0) if row else 0),
            "standby_quota": int((row["standby_quota"] or 0) if row else 0),
            "next_reset_at": int((row["next_reset_at"] or 0) if row else 0),
            "next_recovery_at": int((row["next_recovery_at"] or 0) if row else 0),
            "auto_recover_enabled": True,
        }

    def frontier_candidates(self, panel_id: str, limit: int = 100) -> List[dict]:
        panel_id = str(panel_id or "").strip()
        limit = max(1, int(limit or 100))
        if not panel_id:
            return []
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT panel_id, name, account, priority_group, priority_desired,
                       priority_current, COALESCE(priority_current, priority_desired) AS live_priority,
                       reset_at, last_quota_check_at, last_priority_applied_at
                FROM credential_state
                WHERE panel_id = ?
                  AND present_remote = 1
                  AND enabled = 1
                  AND standby = 0
                  AND invalid_401 = 0
                  AND quota_exhausted = 0
                  AND usage_missing = 0
                  AND priority_desired IS NOT NULL
                  AND priority_group IN ('d0','d1','d2','d3','d4','d5','d6')
                ORDER BY COALESCE(priority_current, priority_desired) DESC,
                         priority_desired DESC,
                         COALESCE(reset_at, 0) ASC,
                         COALESCE(last_quota_check_at, 0) ASC,
                         name ASC
                LIMIT ?
                """,
                (panel_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def quota_priority_drift_candidates(self, panel_id: str, limit: int = 200) -> List[dict]:
        panel_id = str(panel_id or "").strip()
        limit = max(1, int(limit or 200))
        if not panel_id:
            return []
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT panel_id, name, account, priority_group, priority_desired,
                       priority_current, reset_at, last_quota_check_at, last_priority_applied_at
                FROM credential_state
                WHERE panel_id = ?
                  AND present_remote = 1
                  AND invalid_401 = 0
                  AND quota_exhausted = 1
                  AND priority_desired IS NOT NULL
                  AND (priority_current IS NULL OR priority_current <> priority_desired)
                ORDER BY COALESCE(last_quota_check_at, 0) DESC,
                         COALESCE(last_priority_applied_at, 0) ASC,
                         name ASC
                LIMIT ?
                """,
                (panel_id, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def due_quota_recheck_candidates(self, panel_id: str, *, now_ts: Optional[int] = None, grace_seconds: int = 60, limit: int = 500) -> List[dict]:
        panel_id = str(panel_id or "").strip()
        now_ts = self._to_int(now_ts, int(time.time()))
        limit = max(1, int(limit or 500))
        if not panel_id:
            return []
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT panel_id, name, account, priority_group, priority_desired,
                       priority_current, reset_at, last_quota_check_at
                FROM credential_state
                WHERE panel_id = ?
                  AND present_remote = 1
                  AND invalid_401 = 0
                  AND quota_exhausted = 1
                  AND reset_at > 0
                  AND (reset_at + ?) <= ?
                ORDER BY reset_at ASC, COALESCE(last_quota_check_at, 0) ASC, name ASC
                LIMIT ?
                """,
                (panel_id, grace_seconds, now_ts, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def discovery_quota_probe_candidates(
        self,
        panel_id: str,
        *,
        now_ts: Optional[int] = None,
        min_age_seconds: int = 24 * 60 * 60,
        retry_after_seconds: int = 72 * 60 * 60,
        min_cooldown_days: int = 1,
        credential_type: str = "",
        provider: str = "",
        limit: int = 5,
    ) -> List[dict]:
        """Return a small, low-risk batch of discovery-layer credentials missing reset_at.

        These credentials have already been injected into D buckets (priority_desired
        is above the reset_at_missing baseline) but still lack reset timing.  The caller
        should query quota very slowly to discover reset_at, not sweep the whole pool.
        """
        panel_id = str(panel_id or "").strip()
        now_ts = self._to_int(now_ts, int(time.time()))
        min_age_seconds = max(0, self._to_int(min_age_seconds, 24 * 60 * 60))
        retry_after_seconds = max(0, self._to_int(retry_after_seconds, 72 * 60 * 60))
        min_cooldown_days = max(0, self._to_int(min_cooldown_days, 1))
        credential_type = str(credential_type or "").strip().lower()
        provider = str(provider or "").strip().lower()
        limit = max(1, int(limit or 5))
        if not panel_id:
            return []
        args: List[object] = [
            panel_id,
            DISCOVERY_RESET_MISSING_PRIORITY,
            now_ts - min_age_seconds,
            now_ts - retry_after_seconds,
            min_cooldown_days,
            min_cooldown_days,
            now_ts - (min_cooldown_days * 24 * 60 * 60),
        ]
        type_clause = ""
        if credential_type:
            type_clause = " AND lower(credential_type) = ?"
            args.append(credential_type)
        provider_clause = ""
        if provider:
            provider_clause = " AND lower(provider) = ?"
            args.append(provider)
        args.append(limit)
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT panel_id, name, account, provider, credential_type,
                       priority_group, priority_desired, priority_current,
                       reset_at, primary_reset_at, individual_reset_at,
                       discovery_injected_at, discovery_cooldown_days,
                       last_quota_check_at, updated_at
                FROM credential_state
                WHERE panel_id = ?
                  AND present_remote = 1
                  AND enabled = 1
                  AND standby = 0
                  AND invalid_401 = 0
                  AND quota_exhausted = 0
                  AND priority_group = 'reset_at_missing'
                  AND priority_desired IS NOT NULL
                  AND priority_desired > ?
                  AND COALESCE(reset_at, 0) <= 0
                  AND COALESCE(primary_reset_at, 0) <= 0
                  AND COALESCE(individual_reset_at, 0) <= 0
                  AND COALESCE(discovery_injected_at, 0) > 0
                  AND COALESCE(discovery_injected_at, 0) <= ?
                  AND COALESCE(last_quota_check_at, 0) <= ?
                  AND (? <= 0 OR COALESCE(discovery_cooldown_days, 0) >= ? OR COALESCE(discovery_injected_at, 0) <= ?)
                  {type_clause}
                  {provider_clause}
                ORDER BY
                    CASE WHEN COALESCE(last_quota_check_at, 0) <= 0 THEN 0 ELSE 1 END ASC,
                    COALESCE(last_quota_check_at, 0) ASC,
                    COALESCE(discovery_cooldown_days, 0) DESC,
                    COALESCE(discovery_injected_at, updated_at, 0) ASC,
                    COALESCE(priority_desired, 0) ASC,
                    name ASC
                LIMIT ?
                """,
                args,
            ).fetchall()
        return [dict(row) for row in rows]
