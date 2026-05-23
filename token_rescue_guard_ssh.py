#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Deploy/run CPA token rescue guard on CPA hosts from Cleaner.

This script intentionally lives in CliproxyAccountCleaner, not in CLIProxyAPI,
so it survives frequent CPA/CLIProxyAPI container image updates.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

HERE = Path(__file__).resolve().parent
TOKEN_GUARD_PATH = HERE / "token_rescue_guard.py"
SERVER_INFO_FILE = Path(os.environ.get("CLIPROXY_SERVER_INFO_FILE") or "/home/lianghao/服务器信息.txt")
SSH_KNOWN_HOSTS_FILE = Path(os.environ.get("CLIPROXY_SSH_KNOWN_HOSTS_FILE") or "/home/lianghao/.ssh/known_hosts")
REMOTE_SCRIPT = "/opt/cliproxy/bin/cpa-token-rescue-guard.py"
REMOTE_LOG = "/opt/cliproxy/logs/cpa-token-rescue-guard.log"
REMOTE_CRON = "/etc/cron.d/cpa-token-rescue-guard"
SSH_OPTS = [
    "-o", "BatchMode=no",
    "-o", "PreferredAuthentications=password",
    "-o", "PubkeyAuthentication=no",
    "-o", "StrictHostKeyChecking=yes",
    "-o", "ConnectTimeout=15",
]
PANEL_SERVER_MAP = {
    "panel-a": {"server": "cli-vip", "remote_auth_dir": "/opt/cliproxy/auth-dir"},
    "panel-b": {"server": "cli-basic", "remote_auth_dir": "/root/CLIProxyAPI/auths"},
    "panel-c": {"server": "cli-cpa-aging", "remote_auth_dir": "/opt/cliproxy/auth-dir"},
    "panel-d": {"server": "cli-cpa-5", "remote_auth_dir": "/opt/cliproxy/auth-dir"},
}


class GuardSSHError(RuntimeError):
    pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CPA token rescue guard SSH deploy/run helper")
    parser.add_argument("command", choices=["install", "scan", "run", "status", "cron", "remove-cron"])
    parser.add_argument("--panel", default="", help="panel-a/panel-b/panel-c/panel-d; empty means all")
    parser.add_argument("--server", default="", help="server alias override; empty means panel mapping/all mapped servers")
    parser.add_argument("--threshold-days", type=float, default=3.0)
    parser.add_argument("--canary-size", type=int, default=5)
    parser.add_argument("--max-batch", type=int, default=50)
    parser.add_argument("--sleep", type=float, default=0.5)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--canary-fail-ratio-percent", type=float, default=30.0)
    parser.add_argument("--canary-danger-fail-limit", type=int, default=2)
    parser.add_argument("--batch-danger-fail-limit", type=int, default=3)
    parser.add_argument("--refresh-interval-seconds", type=int, default=3600)
    parser.add_argument("--include-disabled", action="store_true", help="also consider disabled/dead auth files")
    parser.add_argument("--disabled-only", action="store_true", help="only consider disabled/dead auth files")
    parser.add_argument("--force-all", action="store_true", help="ignore expiry threshold and refresh all matched candidates")
    parser.add_argument("--min-refresh-age-hours", type=float, default=0.0, help="skip accounts refreshed/attempted within this many hours")
    parser.add_argument("--name", action="append", default=[], help="limit to an account/file name; may be repeated")
    parser.add_argument("--cron-minute", default="17", help="cron minute expression for command=cron")
    parser.add_argument("--cron-hour", default="*/2", help="cron hour expression for command=cron")
    parser.add_argument("--apply", action="store_true", help="for command=run: actually refresh/quarantine")
    parser.add_argument("--install-first", action="store_true", help="install script before scan/run/status/cron")
    parser.add_argument("--yes", action="store_true", help="required for command=run --apply and cron/remove-cron")
    return parser.parse_args()


def load_server_configs() -> Dict[str, Dict[str, str]]:
    if not SERVER_INFO_FILE.exists():
        raise GuardSSHError(f"server info missing: {SERVER_INFO_FILE}")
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
        raise GuardSSHError(f"password missing for server={server}")
    host = str(cfg.get("host") or "").strip()
    user = str(cfg.get("user") or "").strip() or "root"
    if not host:
        raise GuardSSHError(f"host missing for server={server}")
    if not SSH_KNOWN_HOSTS_FILE.exists():
        raise GuardSSHError(f"known_hosts missing: {SSH_KNOWN_HOSTS_FILE}")
    return [
        "sshpass", "-p", password, "ssh",
        *SSH_OPTS,
        "-o", f"UserKnownHostsFile={SSH_KNOWN_HOSTS_FILE}",
        f"{user}@{host}",
    ]


def run_remote(server: str, server_configs: Dict[str, Dict[str, str]], remote_argv: List[str], *, input_bytes: bytes | None = None, timeout: int = 300) -> str:
    cmd = [*ssh_base(server, server_configs), *remote_argv]
    try:
        result = subprocess.run(cmd, input=input_bytes, capture_output=True, timeout=timeout, check=True)
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode("utf-8", errors="ignore").strip()
        stdout = exc.stdout.decode("utf-8", errors="ignore").strip()
        raise GuardSSHError(f"remote failed server={server} argv={remote_argv} stdout={stdout} stderr={stderr}") from exc
    return result.stdout.decode("utf-8", errors="ignore")



def run_remote_shell(server: str, server_configs: Dict[str, Dict[str, str]], script: str, *, timeout: int = 300) -> str:
    return run_remote(server, server_configs, ["bash", "-s"], input_bytes=script.encode("utf-8"), timeout=timeout)

def target_servers(args: argparse.Namespace) -> List[tuple[str, str, str]]:
    # returns (panel_id, server, auth_dir)
    if args.server:
        return [(args.panel or "custom", args.server, "auto")]
    out: List[tuple[str, str, str]] = []
    for panel_id, mapping in PANEL_SERVER_MAP.items():
        if args.panel and args.panel != panel_id:
            continue
        out.append((panel_id, mapping["server"], mapping["remote_auth_dir"]))
    if not out:
        raise GuardSSHError(f"no target matched panel={args.panel!r} server={args.server!r}")
    return out


def install_script(server: str, server_configs: Dict[str, Dict[str, str]]) -> str:
    if not TOKEN_GUARD_PATH.exists():
        raise GuardSSHError(f"token guard script missing: {TOKEN_GUARD_PATH}")
    payload_b64 = base64.b64encode(TOKEN_GUARD_PATH.read_bytes()).decode("ascii")
    remote = f"""set -euo pipefail
install -d -m 700 /opt/cliproxy/bin /opt/cliproxy/logs /opt/cliproxy/backups
base64 -d > {shlex.quote(REMOTE_SCRIPT)} <<'B64'
{payload_b64}
B64
chmod 700 {shlex.quote(REMOTE_SCRIPT)}
python3 -m py_compile {shlex.quote(REMOTE_SCRIPT)}
{shlex.quote(REMOTE_SCRIPT)} --help >/dev/null
echo installed
"""
    return run_remote_shell(server, server_configs, remote, timeout=120).strip()


def guard_args(args: argparse.Namespace, auth_dir: str, command: str) -> List[str]:
    argv = [
        REMOTE_SCRIPT,
        command,
        "--auth-dir", auth_dir,
        "--threshold-days", str(args.threshold_days),
        "--canary-size", str(args.canary_size),
        "--max-batch", str(args.max_batch),
        "--sleep", str(args.sleep),
        "--timeout", str(args.timeout),
        "--canary-fail-ratio-percent", str(args.canary_fail_ratio_percent),
        "--canary-danger-fail-limit", str(args.canary_danger_fail_limit),
        "--batch-danger-fail-limit", str(args.batch_danger_fail_limit),
        "--refresh-interval-seconds", str(args.refresh_interval_seconds),
        "--min-refresh-age-hours", str(args.min_refresh_age_hours),
    ]
    if command == "run" and args.apply:
        argv.append("--apply")
    if args.include_disabled:
        argv.append("--include-disabled")
    if args.disabled_only:
        argv.append("--disabled-only")
    if args.force_all:
        argv.append("--force-all")
    for name in args.name or []:
        if str(name or "").strip():
            argv.extend(["--name", str(name).strip()])
    return argv


def run_guard(server: str, server_configs: Dict[str, Dict[str, str]], args: argparse.Namespace, auth_dir: str, command: str) -> str:
    argv = " ".join(shlex.quote(x) for x in guard_args(args, auth_dir, command))
    remote = f"set -euo pipefail\n{argv}\n"
    return run_remote_shell(server, server_configs, remote, timeout=1800).strip()


def install_cron(server: str, server_configs: Dict[str, Dict[str, str]], args: argparse.Namespace, auth_dir: str) -> str:
    if not args.yes:
        raise GuardSSHError("command=cron requires --yes")
    argv = " ".join(shlex.quote(x) for x in guard_args(args, auth_dir, "run") + ["--apply"])
    cron = (
        "SHELL=/bin/bash\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        f"{args.cron_minute} {args.cron_hour} * * * root {argv} >>{REMOTE_LOG} 2>&1\n"
    )
    cron_b64 = base64.b64encode(cron.encode("utf-8")).decode("ascii")
    remote = f"""set -euo pipefail
base64 -d > {shlex.quote(REMOTE_CRON)} <<'B64'
{cron_b64}
B64
chmod 644 {shlex.quote(REMOTE_CRON)}
echo cron-installed
"""
    return run_remote_shell(server, server_configs, remote, timeout=120).strip()


def remove_cron(server: str, server_configs: Dict[str, Dict[str, str]], args: argparse.Namespace) -> str:
    if not args.yes:
        raise GuardSSHError("command=remove-cron requires --yes")
    return run_remote_shell(server, server_configs, f"rm -f {shlex.quote(REMOTE_CRON)}\necho cron-removed\n", timeout=120).strip()


def status(server: str, server_configs: Dict[str, Dict[str, str]]) -> str:
    remote = f"""set -euo pipefail
if test -x {shlex.quote(REMOTE_SCRIPT)}; then echo script=installed; else echo script=missing; fi
if test -f {shlex.quote(REMOTE_CRON)}; then echo cron=installed; else echo cron=missing; fi
tail -n 5 {shlex.quote(REMOTE_LOG)} 2>/dev/null || true
"""
    return run_remote_shell(server, server_configs, remote, timeout=120).strip()


def main() -> int:
    args = parse_args()
    if args.command == "run" and args.apply and not args.yes:
        raise GuardSSHError("command=run --apply requires --yes")
    server_configs = load_server_configs()
    results = []
    for panel_id, server, auth_dir in target_servers(args):
        item = {"panel": panel_id, "server": server, "auth_dir": auth_dir, "ok": False, "output": ""}
        try:
            if args.command == "install" or args.install_first:
                install_out = install_script(server, server_configs)
                item["install"] = install_out
            if args.command == "install":
                item["output"] = item.get("install", "installed")
            elif args.command == "scan":
                item["output"] = run_guard(server, server_configs, args, auth_dir, "scan")
            elif args.command == "run":
                item["output"] = run_guard(server, server_configs, args, auth_dir, "run")
            elif args.command == "cron":
                item["output"] = install_cron(server, server_configs, args, auth_dir)
            elif args.command == "remove-cron":
                item["output"] = remove_cron(server, server_configs, args)
            elif args.command == "status":
                item["output"] = status(server, server_configs)
            item["ok"] = True
        except Exception as exc:
            item["error"] = str(exc)
        results.append(item)
    print(json.dumps({"ok": all(x.get("ok") for x in results), "results": results}, ensure_ascii=False, indent=2))
    return 0 if all(x.get("ok") for x in results) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except GuardSSHError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        raise SystemExit(2)
