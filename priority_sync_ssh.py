#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional


HERE = Path(__file__).resolve().parent
PRIORITY_SYNC_PATH = HERE / "priority_sync.py"
SERVER_INFO_FILE = Path(os.environ.get("CLIPROXY_SERVER_INFO_FILE") or "/home/lianghao/服务器信息.txt")
SSH_KNOWN_HOSTS_FILE = Path(os.environ.get("CLIPROXY_SSH_KNOWN_HOSTS_FILE") or "/home/lianghao/.ssh/known_hosts")
BACKUP_ROOT = (Path("/data") if Path("/data").exists() else (HERE / "data")) / "priority-sync-ssh-backups"
MANIFEST_VERSION = 1
SSH_OPTS = [
    "-o",
    "BatchMode=no",
    "-o",
    "PreferredAuthentications=password",
    "-o",
    "PubkeyAuthentication=no",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "ConnectTimeout=15",
]
PANEL_SERVER_MAP = {
    "panel-a": {"server": "cli-vip", "remote_auth_dir": "/opt/cliproxy/auth-dir"},
    "panel-b": {"server": "cli-basic", "remote_auth_dir": "/root/CLIProxyAPI/auths"},
    "panel-c": {"server": "cli-cpa-aging", "remote_auth_dir": "/opt/cliproxy/auth-dir"},
    "panel-d": {"server": "cli-cpa-5", "remote_auth_dir": "/opt/cliproxy/auth-dir"},
}


def load_priority_sync_module():
    spec = importlib.util.spec_from_file_location("priority_sync_module", PRIORITY_SYNC_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


mod = load_priority_sync_module()
BACKUP_ROOT = mod.DATA_DIR / "priority-sync-ssh-backups"


class SSHSyncError(RuntimeError):
    pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Fast SSH-backed CPA priority synchronizer")
    parser.add_argument("command", choices=["apply", "restore"])
    parser.add_argument("--config", default=str(mod.CONFIG_PATH))
    parser.add_argument("--cpamanager-base", default=mod.DEFAULT_CPAMANAGER_BASE)
    parser.add_argument("--panel", default="")
    parser.add_argument("--stamp", default="")
    parser.add_argument("--enable-non401", action="store_true")
    parser.add_argument("--priority-only", action="store_true")
    parser.add_argument("--yes", action="store_true")
    return parser.parse_args()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_server_configs() -> Dict[str, Dict[str, str]]:
    if not SERVER_INFO_FILE.exists():
        raise SSHSyncError(f"server info missing: {SERVER_INFO_FILE}")
    servers: Dict[str, Dict[str, str]] = {}
    current = ""
    for raw_line in SERVER_INFO_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            servers.setdefault(current, {"name": current})
            continue
        if current and "=" in line:
            key, value = line.split("=", 1)
            servers.setdefault(current, {"name": current})[key.strip()] = value.strip()
    return servers


def ssh_base(server: str, server_configs: Dict[str, Dict[str, str]]) -> List[str]:
    cfg = server_configs.get(server) or {}
    password = str(cfg.get("password") or "").strip()
    if not password:
        raise SSHSyncError(f"password missing for server={server}")
    host = str(cfg.get("host") or "").strip()
    user = str(cfg.get("user") or "").strip() or "root"
    if not host:
        raise SSHSyncError(f"host missing for server={server}")
    if not SSH_KNOWN_HOSTS_FILE.exists():
        raise SSHSyncError(f"known_hosts missing: {SSH_KNOWN_HOSTS_FILE}")
    target = f"{user}@{host}"
    return [
        "sshpass",
        "-p",
        password,
        "ssh",
        *SSH_OPTS,
        "-o",
        f"UserKnownHostsFile={SSH_KNOWN_HOSTS_FILE}",
        target,
    ]


def run_remote(server: str, server_configs: Dict[str, Dict[str, str]], remote_argv: List[str], *, input_text: Optional[str] = None, timeout: int = 120) -> str:
    cmd = [*ssh_base(server, server_configs), *remote_argv]
    try:
        result = subprocess.run(
            cmd,
            input=input_text,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        raise SSHSyncError(
            f"remote command failed: server={server} argv={remote_argv} stderr={exc.stderr.strip()}"
        ) from exc
    return result.stdout


def pull_remote_auth_dir(server: str, server_configs: Dict[str, Dict[str, str]], remote_auth_dir: str, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    ssh_cmd = [*ssh_base(server, server_configs), "tar", "-C", remote_auth_dir, "-cf", "-", "."]
    tar_cmd = ["tar", "-xf", "-", "-C", str(dest_dir)]
    ssh_proc = subprocess.Popen(ssh_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    tar_proc = subprocess.Popen(tar_cmd, stdin=ssh_proc.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert ssh_proc.stdout is not None
    ssh_proc.stdout.close()
    tar_out, tar_err = tar_proc.communicate()
    ssh_err = ssh_proc.stderr.read().decode("utf-8", errors="ignore") if ssh_proc.stderr else ""
    ssh_code = ssh_proc.wait()
    if ssh_code != 0:
        raise SSHSyncError(f"pull failed: server={server} dir={remote_auth_dir} stderr={ssh_err.strip()}")
    if tar_proc.returncode != 0:
        raise SSHSyncError(f"extract failed: server={server} dir={remote_auth_dir} stderr={tar_err.decode('utf-8', errors='ignore').strip()}")


def push_changed_files(server: str, server_configs: Dict[str, Dict[str, str]], remote_auth_dir: str, upload_dir: Path) -> None:
    ssh_cmd = [*ssh_base(server, server_configs), "tar", "-C", remote_auth_dir, "-xf", "-"]
    tar_cmd = ["tar", "-C", str(upload_dir), "-cf", "-", "."]
    tar_proc = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ssh_proc = subprocess.Popen(ssh_cmd, stdin=tar_proc.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert tar_proc.stdout is not None
    tar_proc.stdout.close()
    ssh_out, ssh_err = ssh_proc.communicate()
    tar_err = tar_proc.stderr.read().decode("utf-8", errors="ignore") if tar_proc.stderr else ""
    tar_code = tar_proc.wait()
    if tar_code != 0:
        raise SSHSyncError(f"create upload tar failed: server={server} stderr={tar_err.strip()}")
    if ssh_proc.returncode != 0:
        raise SSHSyncError(f"push failed: server={server} dir={remote_auth_dir} stderr={ssh_err.decode('utf-8', errors='ignore').strip()}")


def pull_remote_named_files(server: str, server_configs: Dict[str, Dict[str, str]], remote_auth_dir: str, names: List[str], dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    ssh_cmd = [*ssh_base(server, server_configs), "tar", "-C", remote_auth_dir, "-cf", "-", *names]
    tar_cmd = ["tar", "-xf", "-", "-C", str(dest_dir)]
    ssh_proc = subprocess.Popen(ssh_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    tar_proc = subprocess.Popen(tar_cmd, stdin=ssh_proc.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert ssh_proc.stdout is not None
    ssh_proc.stdout.close()
    _, tar_err = tar_proc.communicate()
    ssh_err = ssh_proc.stderr.read().decode("utf-8", errors="ignore") if ssh_proc.stderr else ""
    ssh_code = ssh_proc.wait()
    if ssh_code != 0:
        raise SSHSyncError(f"verify pull failed: server={server} dir={remote_auth_dir} stderr={ssh_err.strip()}")
    if tar_proc.returncode != 0:
        raise SSHSyncError(f"verify extract failed: server={server} dir={remote_auth_dir} stderr={tar_err.decode('utf-8', errors='ignore').strip()}")


def rewrite_priority_status_only(raw_text: str, item, priority_only: bool = False, skip_priority: bool = False) -> str:
    original = json.loads(raw_text)
    before = dict(original)
    if item.needs_priority_update and not bool(skip_priority):
        original["priority"] = int(item.desired_priority)
    if not priority_only and item.needs_status_update:
        original["disabled"] = bool(item.desired_disabled)
    changed_keys = {key for key in set(before) | set(original) if before.get(key) != original.get(key)}
    if changed_keys - {"priority", "disabled"}:
        raise SSHSyncError(f"unexpected field mutation for {item.name}: {sorted(changed_keys)}")
    return json.dumps(original, ensure_ascii=False, indent=2)


def chmod_tree_private(root: Path) -> None:
    for path in root.rglob("*"):
        if path.is_file():
            path.chmod(0o600)
        elif path.is_dir():
            path.chmod(0o700)


def plan_groups(plan: List[object], only_panel: Optional[str]) -> Dict[str, List[object]]:
    grouped: Dict[str, List[object]] = defaultdict(list)
    for item in plan:
        if only_panel and item.panel_id != only_panel:
            continue
        grouped[item.panel_id].append(item)
    return grouped


def apply_once(config_path: Path, cpamanager_base: str, only_panel: Optional[str], enable_non401: bool, priority_only: bool = False) -> str:
    config = mod.load_json(config_path)
    server_configs = load_server_configs()
    plan, summary = mod.build_plan(config, cpamanager_base, enable_non401=enable_non401)
    limited_keys = mod.priority_rate_limited_keys(config_path, config, plan)
    grouped = plan_groups(plan, only_panel)
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime())
    stamp_root = BACKUP_ROOT / stamp
    manifest = {
        "version": MANIFEST_VERSION,
        "created_at": int(time.time()),
        "cpamanager_base": cpamanager_base,
        "enable_non401": bool(enable_non401),
        "summary": summary if not only_panel else {only_panel: summary.get(only_panel) or {}},
        "servers": {},
    }

    for panel_id, items in grouped.items():
        mapping = PANEL_SERVER_MAP.get(panel_id)
        if mapping is None:
            raise SSHSyncError(f"missing server mapping for panel={panel_id}")
        server = mapping["server"]
        remote_auth_dir = mapping["remote_auth_dir"]
        server_root = stamp_root / server
        original_root = server_root / "original"
        upload_root = server_root / "upload"
        pull_remote_auth_dir(server, server_configs, remote_auth_dir, original_root)
        chmod_tree_private(server_root)

        server_entries = []
        skipped_rate_limited = 0
        for item in items:
            priority_limited = (item.panel_id, item.name) in limited_keys and item.needs_priority_update
            if priority_only:
                if not item.needs_priority_update:
                    continue
                if priority_limited:
                    setattr(item, "priority_apply_skipped_rate_limit", True)
                    skipped_rate_limited += 1
                    continue
            elif (
                item.classification == "reset_at_missing"
                and not bool(getattr(item, "discovery_injected", False))
                and not item.needs_status_update
            ):
                continue
            elif priority_limited and not item.needs_status_update:
                setattr(item, "priority_apply_skipped_rate_limit", True)
                skipped_rate_limited += 1
                continue
            source_path = original_root / item.name
            if not source_path.exists():
                raise SSHSyncError(f"missing live auth file after pull: server={server} name={item.name}")
            raw_text = source_path.read_text(encoding="utf-8")
            item.current_priority = mod.parse_priority_from_json(raw_text)
            priority_limited = (item.panel_id, item.name) in limited_keys and item.needs_priority_update
            if not item.needs_change:
                continue
            if priority_limited:
                setattr(item, "priority_apply_skipped_rate_limit", True)
                skipped_rate_limited += 1
            new_text = rewrite_priority_status_only(raw_text, item, priority_only=priority_only, skip_priority=priority_limited)
            if item.needs_priority_update and not priority_limited:
                setattr(item, "priority_applied_this_run", True)
            upload_path = upload_root / item.name
            upload_path.parent.mkdir(parents=True, exist_ok=True)
            upload_path.write_text(new_text, encoding="utf-8")
            os.chmod(upload_path, 0o600)
            server_entries.append(
                {
                    "panel_id": item.panel_id,
                    "panel_name": item.panel_name,
                    "name": item.name,
                    "account": item.account,
                    "classification": item.classification,
                    "priority_group": item.priority_group,
                    "discovery_injected": bool(getattr(item, "discovery_injected", False)),
                    "discovery_bucket": getattr(item, "discovery_bucket", ""),
                    "discovery_slot": getattr(item, "discovery_slot", 0),
                    "discovery_injected_at": getattr(item, "discovery_injected_at", 0),
                    "discovery_cooldown_days": getattr(item, "discovery_cooldown_days", 0),
                    "discovery_cooldown_bucket": getattr(item, "discovery_cooldown_bucket", ""),
                    "reset_at": item.current_reset_at,
                    "priority_bias": item.priority_bias,
                    "current_disabled": item.current_disabled,
                    "desired_disabled": item.desired_disabled,
                    "current_priority": item.current_priority,
                    "desired_priority": item.desired_priority,
                    "priority_applied": bool(getattr(item, "priority_applied_this_run", False)),
                    "priority_rate_limited": bool(getattr(item, "priority_apply_skipped_rate_limit", False)),
                    "original_sha256": sha256_bytes(raw_text.encode("utf-8")),
                    "upload_sha256": sha256_bytes(new_text.encode("utf-8")),
                }
            )

        if server_entries:
            push_changed_files(server, server_configs, remote_auth_dir, upload_root)
            verify_root = server_root / "verify"
            pull_remote_named_files(server, server_configs, remote_auth_dir, sorted(entry["name"] for entry in server_entries), verify_root)
            for entry in server_entries:
                name = entry["name"]
                verify_path = verify_root / name
                if not verify_path.exists():
                    raise SSHSyncError(f"verify file missing: server={server} name={name}")
                actual_hash = sha256_bytes(verify_path.read_bytes())
                if actual_hash != entry["upload_sha256"]:
                    raise SSHSyncError(f"remote verify failed: server={server} name={name}")

        manifest["servers"][server] = {
            "panel_ids": sorted({item.panel_id for item in items}),
            "remote_auth_dir": remote_auth_dir,
            "changed": len(server_entries),
            "skipped_rate_limited": skipped_rate_limited,
            "entries": server_entries,
        }

    manifest_path = stamp_root / "manifest.json"
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    mod.write_json(manifest_path, manifest)
    chmod_tree_private(stamp_root)
    synced_plan = []
    for items in grouped.values():
        synced_plan.extend(items)
    mod.sync_priority_plan_to_db(config_path, synced_plan, applied=True)
    total_changed = sum(int((server_data or {}).get("changed") or 0) for server_data in (manifest.get("servers") or {}).values())
    total_skipped_rate_limited = sum(int((server_data or {}).get("skipped_rate_limited") or 0) for server_data in (manifest.get("servers") or {}).values())
    print(f"changed={total_changed}")
    print(f"skipped_rate_limited={total_skipped_rate_limited}")
    return stamp


def restore_once(stamp: str, only_panel: Optional[str]) -> None:
    server_configs = load_server_configs()
    stamp_root = BACKUP_ROOT / stamp
    manifest_path = stamp_root / "manifest.json"
    if not manifest_path.exists():
        raise SSHSyncError(f"missing manifest: {manifest_path}")
    manifest = mod.load_json(manifest_path)
    for server, server_data in (manifest.get("servers") or {}).items():
        panel_ids = set(server_data.get("panel_ids") or [])
        if only_panel and only_panel not in panel_ids:
            continue
        remote_auth_dir = str(server_data.get("remote_auth_dir") or "").strip()
        if not remote_auth_dir:
            raise SSHSyncError(f"missing remote_auth_dir in manifest for {server}")
        restore_root = stamp_root / server / "restore"
        if restore_root.exists():
            shutil.rmtree(restore_root)
        restore_root.mkdir(parents=True, exist_ok=True)
        for entry in (server_data.get("entries") or []):
            name = str(entry.get("name") or "").strip()
            if not name:
                continue
            panel_id = str(entry.get("panel_id") or "").strip()
            if only_panel and panel_id != only_panel:
                continue
            original_path = stamp_root / server / "original" / name
            if not original_path.exists():
                raise SSHSyncError(f"missing original for restore: {original_path}")
            target_path = restore_root / name
            target_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(original_path, target_path)
            os.chmod(target_path, 0o600)
        if any(restore_root.rglob("*")):
            push_changed_files(server, server_configs, remote_auth_dir, restore_root)


def main() -> int:
    args = parse_args()
    only_panel = str(args.panel or "").strip() or None

    if args.command == "restore":
        if not args.stamp:
            raise SSHSyncError("restore requires --stamp")
        if not args.yes:
            raise SSHSyncError("restore requires --yes")
        restore_once(args.stamp, only_panel)
        print(f"restore completed: stamp={args.stamp}")
        return 0

    if not args.yes:
        raise SSHSyncError("apply requires --yes")
    stamp = apply_once(Path(args.config), args.cpamanager_base, only_panel, enable_non401=bool(args.enable_non401), priority_only=bool(args.priority_only))
    print(f"apply completed: backup_stamp={stamp}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (SSHSyncError, mod.SyncError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(1)
