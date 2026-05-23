#!/usr/bin/env python3
"""CPA Codex token early-rescue guard.

Implements: ahead-of-time inspection, single-thread refresh, small canary,
circuit breaker, and bad-account quarantine. Never prints tokens.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import fcntl
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Any

TOKEN_URL = "https://auth.openai.com/oauth/token"
CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
SCOPE = "openid profile email"
DANGEROUS_CODES = {
    "refresh_token_reused",
    "refresh_token_invalidated",
    "app_session_terminated",
    "invalid_grant",
}


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def utc_stamp() -> str:
    return utc_now().strftime("%Y%m%d-%H%M%S")


def parse_time(value: Any) -> dt.datetime | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return dt.datetime.fromtimestamp(float(value), dt.timezone.utc)
        except Exception:
            return None
    text = str(value).strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except Exception:
        return None


def jwt_payload(token: str) -> dict[str, Any]:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        payload = parts[1] + "=" * ((4 - len(parts[1]) % 4) % 4)
        return json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except Exception:
        return {}


def access_expiry(data: dict[str, Any]) -> tuple[dt.datetime | None, str]:
    for key in ("expired", "expires_at", "expiry"):
        parsed = parse_time(data.get(key))
        if parsed:
            return parsed, key
    payload = jwt_payload(str(data.get("access_token") or ""))
    exp = payload.get("exp")
    if exp:
        try:
            return dt.datetime.fromtimestamp(float(exp), dt.timezone.utc), "access_token.exp"
        except Exception:
            return None, ""
    return None, ""


def account_id_from_claims(claims: dict[str, Any]) -> str:
    auth = claims.get("https://api.openai.com/auth") or {}
    if isinstance(auth, dict):
        return str(auth.get("chatgpt_account_id") or auth.get("account_id") or "").strip()
    return ""


def email_from_claims(claims: dict[str, Any]) -> str:
    profile = claims.get("https://api.openai.com/profile") or {}
    if isinstance(profile, dict) and profile.get("email"):
        return str(profile.get("email")).strip()
    if claims.get("email"):
        return str(claims.get("email")).strip()
    return ""


def atomic_json_write(path: Path, data: dict[str, Any]) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
            f.write("\n")
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except Exception:
            pass


def discover_auth_dir() -> Path:
    cmd = [
        "docker",
        "inspect",
        "-f",
        '{{range .Mounts}}{{if eq .Destination "/root/.cli-proxy-api"}}{{println .Source}}{{end}}{{end}}',
        "cli-proxy-api",
    ]
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
        for line in out.splitlines():
            p = Path(line.strip())
            if p.is_dir():
                return p
    except Exception:
        pass
    for candidate in (Path("/opt/cliproxy/auth-dir"), Path("/root/CLIProxyAPI/auths"), Path("/opt/cliproxy/auths")):
        if candidate.is_dir():
            return candidate
    raise SystemExit("could not discover auth dir; pass --auth-dir")


def refresh_once(refresh_token: str, timeout: int) -> tuple[int, dict[str, Any]]:
    form = urllib.parse.urlencode({
        "client_id": CLIENT_ID,
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "scope": SCOPE,
    }).encode("utf-8")
    req = urllib.request.Request(
        TOKEN_URL,
        data=form,
        headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        try:
            payload = json.loads(body)
        except Exception:
            payload = {"raw": body[:500]}
        return int(e.code), payload
    except Exception as e:
        return 0, {"exception": e.__class__.__name__, "message": str(e)[:300]}


def error_code(payload: dict[str, Any]) -> str:
    err = payload.get("error") if isinstance(payload, dict) else None
    if isinstance(err, dict):
        return str(err.get("code") or err.get("error") or "").strip() or "unknown_error"
    if isinstance(err, str):
        return err.strip() or "unknown_error"
    if isinstance(payload, dict) and payload.get("exception"):
        return str(payload.get("exception"))
    return "unknown"


def expiry_bucket(expiry: dt.datetime | None, now: dt.datetime) -> str:
    if expiry is None:
        return "missing"
    days = (expiry - now).total_seconds() / 86400.0
    if days < 0:
        return "expired"
    if days < 1:
        return "0-1d"
    if days < 3:
        return "1-3d"
    if days < 5:
        return "3-5d"
    if days < 7:
        return "5-7d"
    if days < 14:
        return "7-14d"
    return ">=14d"


def backup_file(path: Path, auth_dir: Path, backup_dir: Path, copied: set[str]) -> None:
    rel = str(path.relative_to(auth_dir))
    if rel in copied:
        return
    dst = backup_dir / rel
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(path, dst)
    copied.add(rel)


def load_auths(auth_dir: Path, now: dt.datetime) -> tuple[list[dict[str, Any]], Counter, Counter, Counter]:
    items: list[dict[str, Any]] = []
    counts = Counter()
    active_expiry = Counter()
    disabled_expiry = Counter()
    for path in sorted(auth_dir.glob("*.json")):
        counts["files"] += 1
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            counts["json_error"] += 1
            continue
        typ = str(data.get("type") or "unknown").lower()
        counts[f"type:{typ}"] += 1
        if typ != "codex":
            continue
        counts["codex_total"] += 1
        disabled = bool(data.get("disabled"))
        if disabled:
            counts["codex_disabled"] += 1
        else:
            counts["codex_active"] += 1
        expiry, expiry_source = access_expiry(data)
        bucket = expiry_bucket(expiry, now)
        (disabled_expiry if disabled else active_expiry)[bucket] += 1
        items.append({
            "path": path,
            "name": path.name,
            "data": data,
            "disabled": disabled,
            "expiry": expiry,
            "expiry_source": expiry_source,
            "expiry_bucket": bucket,
            "has_refresh_token": bool(data.get("refresh_token")),
            "refresh_health": str(data.get("refresh_health") or ""),
        })
    return items, counts, active_expiry, disabled_expiry


def ensure_refresh_interval(items: list[dict[str, Any]], auth_dir: Path, backup_dir: Path, copied: set[str], seconds: int) -> int:
    if seconds <= 0:
        return 0
    changed = 0
    for item in items:
        path: Path = item["path"]
        data = dict(item["data"])
        if data.get("refresh_interval_seconds") == seconds:
            continue
        backup_file(path, auth_dir, backup_dir, copied)
        data["refresh_interval_seconds"] = seconds
        atomic_json_write(path, data)
        item["data"] = data
        changed += 1
    return changed


def latest_refresh_touch(data: dict[str, Any]) -> dt.datetime | None:
    latest = None
    for key in (
        "token_rescue_last_attempt_at",
        "token_rescue_last_success_at",
        "last_rescue_at",
        "refresh_health_checked_at",
        "last_refresh",
    ):
        parsed = parse_time(data.get(key))
        if parsed and (latest is None or parsed > latest):
            latest = parsed
    return latest


def is_recently_touched(item: dict[str, Any], now: dt.datetime, min_age_hours: float) -> bool:
    if min_age_hours <= 0:
        return False
    latest = latest_refresh_touch(item.get("data") or {})
    if latest is None:
        return False
    return latest > now - dt.timedelta(hours=float(min_age_hours))


def candidate_items(
    items: list[dict[str, Any]],
    now: dt.datetime,
    threshold_days: float,
    *,
    include_disabled: bool = False,
    disabled_only: bool = False,
    force_all: bool = False,
    names: set[str] | None = None,
    min_refresh_age_hours: float = 0.0,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    cutoff = now + dt.timedelta(days=threshold_days)
    wanted = {str(x or "").strip() for x in (names or set()) if str(x or "").strip()}
    out = []
    stats = {"matched_before_recent_filter": 0, "skipped_recent": 0}
    for item in items:
        if wanted and str(item.get("name") or "").strip() not in wanted:
            continue
        if disabled_only and not item["disabled"]:
            continue
        if item["disabled"] and not (include_disabled or disabled_only):
            continue
        if not item["has_refresh_token"]:
            continue
        expiry = item["expiry"]
        if force_all or expiry is None or expiry <= cutoff:
            stats["matched_before_recent_filter"] += 1
            if is_recently_touched(item, now, min_refresh_age_hours):
                stats["skipped_recent"] += 1
                continue
            out.append(item)
    out.sort(key=lambda x: (x["expiry"] or dt.datetime.min.replace(tzinfo=dt.timezone.utc), x["name"]))
    return out, stats


def record_refresh_attempt(item: dict[str, Any], auth_dir: Path, backup_dir: Path, copied: set[str], interval_seconds: int, phase: str) -> None:
    path: Path = item["path"]
    data = dict(item["data"])
    backup_file(path, auth_dir, backup_dir, copied)
    now = utc_now().isoformat()
    data["token_rescue_last_attempt_at"] = now
    data["token_rescue_last_phase"] = str(phase or "")
    if interval_seconds > 0:
        data["refresh_interval_seconds"] = interval_seconds
    atomic_json_write(path, data)
    item["data"] = data


def apply_refresh_success(item: dict[str, Any], payload: dict[str, Any], auth_dir: Path, backup_dir: Path, copied: set[str], interval_seconds: int) -> bool:
    path: Path = item["path"]
    data = dict(item["data"])
    access = str(payload.get("access_token") or "")
    refresh = str(payload.get("refresh_token") or "")
    id_token = str(payload.get("id_token") or "")
    expires_in = int(payload.get("expires_in") or 0)
    if not access or not id_token or expires_in <= 0:
        return False
    claims = jwt_payload(id_token)
    backup_file(path, auth_dir, backup_dir, copied)
    data["access_token"] = access
    data["id_token"] = id_token
    if refresh:
        data["refresh_token"] = refresh
    account_id = account_id_from_claims(claims)
    email = email_from_claims(claims)
    if account_id:
        data["account_id"] = account_id
    if email:
        data["email"] = email
    data["expired"] = (utc_now() + dt.timedelta(seconds=expires_in)).isoformat()
    data["last_refresh"] = utc_now().isoformat()
    data["token_rescue_last_success_at"] = utc_now().isoformat()
    data["type"] = "codex"
    data["status"] = "success"
    data["disabled"] = False
    data.pop("refresh_health", None)
    data.pop("refresh_health_checked_at", None)
    data.pop("last_rescue_error", None)
    data.pop("last_rescue_status", None)
    if interval_seconds > 0:
        data["refresh_interval_seconds"] = interval_seconds
    atomic_json_write(path, data)
    item["data"] = data
    return True


def quarantine_failure(item: dict[str, Any], code: str, status: int, auth_dir: Path, backup_dir: Path, copied: set[str], interval_seconds: int) -> None:
    path: Path = item["path"]
    data = dict(item["data"])
    backup_file(path, auth_dir, backup_dir, copied)
    data["disabled"] = True
    data["status"] = "disabled"
    data["status_message"] = f"quarantined by cpa-token-rescue-guard: {code or 'unknown'} (HTTP {status})"
    data["refresh_health"] = "refresh_token_invalid_or_reused" if code in DANGEROUS_CODES else "refresh_failed"
    data["refresh_health_code"] = code
    data["refresh_health_http_status"] = status
    data["refresh_health_checked_at"] = utc_now().isoformat()
    if interval_seconds > 0:
        data["refresh_interval_seconds"] = interval_seconds
    atomic_json_write(path, data)
    item["data"] = data
    item["disabled"] = True


def annotate_transient_failure(item: dict[str, Any], code: str, status: int, auth_dir: Path, backup_dir: Path, copied: set[str], interval_seconds: int) -> None:
    path: Path = item["path"]
    data = dict(item["data"])
    backup_file(path, auth_dir, backup_dir, copied)
    data["last_rescue_error"] = code
    data["last_rescue_status"] = status
    data["last_rescue_at"] = utc_now().isoformat()
    if interval_seconds > 0:
        data["refresh_interval_seconds"] = interval_seconds
    atomic_json_write(path, data)
    item["data"] = data


def process_refreshes(
    selected: list[dict[str, Any]],
    auth_dir: Path,
    backup_dir: Path,
    copied: set[str],
    args: argparse.Namespace,
    phase: str,
) -> dict[str, Any]:
    result = {
        "phase": phase,
        "selected": len(selected),
        "attempted": 0,
        "refreshed": 0,
        "failed": 0,
        "dangerous_failed": 0,
        "quarantined": 0,
        "failure_codes": {},
        "stopped_by_circuit": False,
    }
    failures = Counter()
    for idx, item in enumerate(selected, 1):
        result["attempted"] += 1
        record_refresh_attempt(item, auth_dir, backup_dir, copied, args.refresh_interval_seconds, phase)
        status, payload = refresh_once(str(item["data"].get("refresh_token") or ""), args.timeout)
        if status == 200 and apply_refresh_success(item, payload, auth_dir, backup_dir, copied, args.refresh_interval_seconds):
            result["refreshed"] += 1
        else:
            code = error_code(payload)
            failures[f"http_{status}:{code}"] += 1
            result["failed"] += 1
            dangerous = code in DANGEROUS_CODES or status == 401
            if dangerous:
                result["dangerous_failed"] += 1
                if args.quarantine:
                    quarantine_failure(item, code, status, auth_dir, backup_dir, copied, args.refresh_interval_seconds)
                    result["quarantined"] += 1
            elif args.annotate_failures:
                annotate_transient_failure(item, code, status, auth_dir, backup_dir, copied, args.refresh_interval_seconds)
        result["failure_codes"] = dict(failures)
        if phase == "batch" and result["dangerous_failed"] >= args.batch_danger_fail_limit:
            result["stopped_by_circuit"] = True
            break
        if args.sleep > 0 and idx < len(selected):
            time.sleep(args.sleep)
    return result


def write_report(report_dir: Path, report: dict[str, Any]) -> Path:
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / f"cpa-token-rescue-guard-{report['run_id']}.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def acquire_lock(lock_file: Path):
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    f = open(lock_file, "w")
    try:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit(f"another rescue guard run is active: {lock_file}")
    f.write(f"pid={os.getpid()} started={utc_now().isoformat()}\n")
    f.flush()
    return f


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="CPA Codex early token rescue guard")
    ap.add_argument("command", choices=["scan", "run"], help="scan = no token refresh; run = canary+batch when --apply is set")
    ap.add_argument("--auth-dir", default="auto")
    ap.add_argument("--threshold-days", type=float, default=3.0)
    ap.add_argument("--canary-size", type=int, default=5)
    ap.add_argument("--max-batch", type=int, default=50)
    ap.add_argument("--sleep", type=float, default=0.5)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--canary-fail-ratio-percent", type=float, default=30.0)
    ap.add_argument("--canary-danger-fail-limit", type=int, default=2)
    ap.add_argument("--batch-danger-fail-limit", type=int, default=3)
    ap.add_argument("--refresh-interval-seconds", type=int, default=3600)
    ap.add_argument("--include-disabled", action="store_true", help="also consider disabled/dead auth files")
    ap.add_argument("--disabled-only", action="store_true", help="only consider disabled/dead auth files")
    ap.add_argument("--force-all", action="store_true", help="ignore expiry threshold and refresh all matched candidates")
    ap.add_argument("--min-refresh-age-hours", type=float, default=0.0, help="skip accounts refreshed/attempted within this many hours")
    ap.add_argument("--name", action="append", default=[], help="limit to an account/file name; may be repeated")
    ap.add_argument("--report-dir", default="/opt/cliproxy/logs/token-rescue-guard")
    ap.add_argument("--backup-dir", default="/opt/cliproxy/backups/token-rescue-guard")
    ap.add_argument("--lock-file", default="/tmp/cpa-token-rescue-guard.lock")
    ap.add_argument("--apply", action="store_true", help="actually write files and call token endpoint")
    ap.add_argument("--quarantine", action="store_true", default=True, help="quarantine dangerous failures in apply mode")
    ap.add_argument("--no-quarantine", dest="quarantine", action="store_false")
    ap.add_argument("--annotate-failures", action="store_true", help="write transient failure notes too")
    args = ap.parse_args(argv)

    lock_handle = acquire_lock(Path(args.lock_file))
    _ = lock_handle
    run_id = utc_stamp()
    now = utc_now()
    auth_dir = discover_auth_dir() if args.auth_dir == "auto" else Path(args.auth_dir)
    if not auth_dir.is_dir():
        raise SystemExit(f"auth dir not found: {auth_dir}")

    report_dir = Path(args.report_dir)
    backup_dir = Path(args.backup_dir) / run_id
    items, counts, active_expiry, disabled_expiry = load_auths(auth_dir, now)
    selected_names = {str(x or "").strip() for x in (args.name or []) if str(x or "").strip()}
    min_refresh_age_hours = max(0.0, float(args.min_refresh_age_hours or 0.0))
    candidates, candidate_filter_stats = candidate_items(
        items,
        now,
        args.threshold_days,
        include_disabled=bool(args.include_disabled),
        disabled_only=bool(args.disabled_only),
        force_all=bool(args.force_all),
        names=selected_names,
        min_refresh_age_hours=min_refresh_age_hours,
    )
    report: dict[str, Any] = {
        "run_id": run_id,
        "command": args.command,
        "apply": bool(args.apply),
        "auth_dir": str(auth_dir),
        "threshold_days": args.threshold_days,
        "canary_size": args.canary_size,
        "max_batch": args.max_batch,
        "include_disabled": bool(args.include_disabled),
        "disabled_only": bool(args.disabled_only),
        "force_all": bool(args.force_all),
        "min_refresh_age_hours": min_refresh_age_hours,
        "selected_names": sorted(selected_names),
        "candidate_filter": dict(candidate_filter_stats),
        "counts": dict(counts),
        "active_expiry": dict(active_expiry),
        "disabled_expiry": dict(disabled_expiry),
        "candidate_count": len(candidates),
        "candidate_sample": [x["name"] for x in candidates[:10]],
        "backup_dir": str(backup_dir) if args.apply else "",
        "refresh_interval_changed": 0,
        "refresh_interval_scope": "candidates" if (args.disabled_only or selected_names or args.force_all) else "all",
        "canary": None,
        "batch": None,
        "circuit_open": False,
        "decision": "scan_only",
    }

    copied: set[str] = set()
    if args.apply:
        backup_dir.mkdir(parents=True, exist_ok=True)
        interval_items = candidates if (args.disabled_only or selected_names or args.force_all) else items
        changed = ensure_refresh_interval(interval_items, auth_dir, backup_dir, copied, args.refresh_interval_seconds)
        report["refresh_interval_changed"] = changed

    if args.command == "run" and args.apply and candidates:
        selected_total = candidates[: max(0, args.max_batch)] if args.max_batch > 0 else candidates
        canary = selected_total[: max(0, args.canary_size)]
        report["decision"] = "canary"
        canary_result = process_refreshes(canary, auth_dir, backup_dir, copied, args, "canary")
        report["canary"] = canary_result
        attempted = max(1, int(canary_result["attempted"] or 0))
        fail_ratio = (int(canary_result["failed"] or 0) * 100.0) / attempted
        dangerous = int(canary_result["dangerous_failed"] or 0)
        if dangerous >= args.canary_danger_fail_limit or fail_ratio >= args.canary_fail_ratio_percent:
            report["circuit_open"] = True
            report["decision"] = "canary_circuit_open"
        else:
            remaining = selected_total[len(canary):]
            if remaining:
                report["decision"] = "batch"
                report["batch"] = process_refreshes(remaining, auth_dir, backup_dir, copied, args, "batch")
                if report["batch"].get("stopped_by_circuit"):
                    report["circuit_open"] = True
                    report["decision"] = "batch_circuit_open"
            else:
                report["decision"] = "canary_only_no_remaining"
    elif args.command == "run" and not args.apply:
        report["decision"] = "dry_run_no_refresh"
    elif args.command == "run" and not candidates:
        report["decision"] = "no_candidates"

    report["modified_file_backups"] = len(copied)
    path = write_report(report_dir, report)
    report["report_path"] = str(path)
    # Keep stdout concise and token-free for cron/log scraping.
    summary = {
        "ok": True,
        "run_id": run_id,
        "decision": report["decision"],
        "apply": report["apply"],
        "auth_dir": report["auth_dir"],
        "candidate_count": report["candidate_count"],
        "include_disabled": report["include_disabled"],
        "disabled_only": report["disabled_only"],
        "force_all": report["force_all"],
        "min_refresh_age_hours": report["min_refresh_age_hours"],
        "selected_count": len(report["selected_names"]),
        "candidate_filter": report["candidate_filter"],
        "refresh_interval_scope": report["refresh_interval_scope"],
        "active_expiry": report["active_expiry"],
        "disabled_expiry": report["disabled_expiry"],
        "canary": report["canary"],
        "batch": report["batch"],
        "circuit_open": report["circuit_open"],
        "report_path": str(path),
    }
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
