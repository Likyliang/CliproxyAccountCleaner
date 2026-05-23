# CliproxyAccountCleaner

面向 CLIProxy 管理端的账号巡检与批量处理工具。

当前提供 3 种运行方式：

- 桌面模式（Tk）
- 网页模式（默认入口）
- CLI 交互模式（适合服务器 / 容器 / 远程终端）

同时支持 Docker 部署，并带有网页登录保护与 TOTP 二步验证。

## 当前能力

### 检测

- 401 无效检测
- 额度检测（周额度 + 5 小时额度）
- 联合检测（401 + 额度）

### 批量动作

- 关闭选中账号
- 恢复已关闭账号
- 永久删除账号
- 加入备用池
- 备用转活跃（检测后再开启）

### 自动调度

- 默认采用低风险自动调度：大巡检/主动 401 巡检默认关闭，保留手动入口
- 周期性读取 CPA 自己标记的“有问题凭证”，避免主动扫前沿窗口
- 401 账号可自动停用、删除或仅标记
- 额度耗尽账号可自动关闭、删除或仅标记
- 已知 `reset_at` 的额度低层账号到点后才小范围恢复检查
- 健康凭证按优先级自适应分桶轮询，避免同一凭证被 CPA 反复命中
- 待发现凭证可安全进入健康分桶分担流量，同时保留“发现层”统计
- 已入桶但仍无 `reset_at` 的待发现凭证会逐日降温后移，并可在 Web 中单独筛选
- 发现层缺 `reset_at` 凭证可按低频、小批量、低并发“慢探测”补齐 reset 时间，避免大规模扫号
- 自动任务支持随机错峰，避免多面板/多任务固定秒点同时触发
- 风控保护模式可自动熔断/降速、限制单账号触达次数、canary 小批次试探，并隔离疑似高风险凭证

### 运行与部署

- Web 模式登录页、会话管理与 TOTP 二步验证
- Web 模式支持通过 `panels` 配置统一监控多个 CPA 面板
- Web 模式提供 Codex Token 急救入口：扫描、早救当前面板、接管强刷当前面板、死亡账号强救、选中账号强制刷新
- Docker / Docker Compose 部署
- 无 `tkinter` 环境下可直接使用 Web 模式

## 项目结构

```text
CliproxyAccountCleaner.py      主入口，默认启动 Web 模式
CliproxyAccountCleaner_cli.py  CLI 交互模式
cliproxy_web_mode.py           Web 端逻辑
credential_db.py               本地凭证状态库
priority_sync.py               优先级计划与管理端同步
priority_sync_ssh.py           SSH 快速优先级同步
token_rescue_guard.py          CPA 宿主机侧 Codex token 急救守护
token_rescue_guard_ssh.py      Cleaner 侧 SSH 安装/扫描/急救入口
config.example.json            配置模板
Dockerfile
docker-compose.yml
pyproject.toml
```

## 快速开始

### 1. 准备配置

仓库默认提交的是模板文件，请先复制一份真实配置：

```powershell
Copy-Item .\config.example.json .\config.json
```

或：

```bash
cp ./config.example.json ./config.json
```

`config.json` 已被 `.gitignore` 忽略，不会进入版本控制。

### 2. 本地运行

推荐使用 `uv`：

```bash
uv run .\CliproxyAccountCleaner.py --no-browser
```

默认是 Web 模式，访问：

```text
http://127.0.0.1:8765
```

桌面模式：

```bash
uv run .\CliproxyAccountCleaner.py --desktop
```

CLI 模式：

```bash
uv run .\CliproxyAccountCleaner_cli.py
```

如果不用 `uv`，也可以直接安装依赖后运行：

```bash
pip install requests aiohttp
python CliproxyAccountCleaner.py --no-browser
```

## 运行模式说明

### Web 模式

- `CliproxyAccountCleaner.py` 默认进入 Web 模式
- 支持刷新、401 检测、额度检测、联合检测
- 支持关闭、恢复、删除、备用池管理
- 支持自动巡检和关闭进度展示
- 支持在一个页面里通过标签切换多个 CPA 面板工作区
- 手动操作默认只作用当前标签对应的面板，自动巡检仍可同时轮询多个面板
- 支持在 “Codex Token 急救” 区块直接触发当前面板的 token 扫描/刷新急救
- 可通过 `web_login_username` / `web_login_password` 开启登录保护
- 可通过 `web_totp_secret` 为网页登录追加验证器动态码

说明：

- 多面板聚合能力当前接入的是 Web 模式（默认入口）
- 桌面模式和 CLI 模式当前仍按单面板配置运行
- Web 界面里“多面板 JSON”对应 `config.json` 里的 `panels` 数组

启动参数：

```bash
python CliproxyAccountCleaner.py --host 127.0.0.1 --port 8765 --no-browser
```

### 桌面模式

```bash
python CliproxyAccountCleaner.py --desktop
```

说明：

- 需要 `tkinter`
- 更适合本地 Windows 环境
- 在 Docker / 无桌面环境中请改用 Web 或 CLI 模式

### CLI 模式

```bash
python CliproxyAccountCleaner_cli.py
```

CLI 版适合服务器或 SSH 环境，支持：

- 手动检测 401 / 额度 / 联合检测
- 批量停用 / 删除问题账号、关闭额度耗尽账号
- 自动巡检独立状态界面
- 手动长流程按 `Q` 取消
- 自动巡检状态界面支持 `R` 立即执行、`S` 停止、`M` 返回主菜单

## 配置说明

如果你是手工编辑 `config.json`，建议使用下面这一组字段名：

- `base_url`
- `token` 或 `cpa_password`
- `panels`
- `target_type`
- `provider`
- `workers`
- `quota_workers`
- `delete_workers`
- `close_workers`
- `enable_workers`
- `timeout`
- `retries`
- `weekly_quota_threshold`
- `primary_quota_threshold`
- `auto_enabled`
- `auto_interval_minutes`
- `auto_action_401`
- `auto_action_quota`
- `auto_keep_active_count`
- `auto_allow_scan_closed`
- `auto_recover_quota_reset`
- `standby_output`
- `web_login_username`
- `web_login_password`
- `web_totp_secret`
- `priority_adaptive_rotation_enabled`
- `priority_rotation_bucket_min_size`
- `priority_rotation_bucket_max_size`
- `priority_rotation_target_buckets`
- `priority_discovery_injection_enabled`
- `priority_discovery_injection_min_per_bucket`
- `priority_discovery_injection_max_per_bucket`
- `priority_discovery_cooldown_enabled`
- `priority_discovery_cooldown_after_hours`
- `priority_discovery_cooldown_max_days`
- `auto_discovery_quota_probe_enabled`
- `auto_discovery_quota_probe_interval_minutes`
- `auto_discovery_quota_probe_limit`
- `auto_discovery_quota_probe_workers`
- `auto_discovery_quota_probe_min_age_hours`
- `auto_discovery_quota_probe_retry_hours`
- `auto_discovery_quota_probe_min_cooldown_days`

示例：

```json
{
  "base_url": "http://127.0.0.1:2083",
  "token": "your-token",
  "panels": [
    {
      "id": "panel-a",
      "name": "主面板A",
      "base_url": "https://panel-a.example.com",
      "token": "token-a",
      "enabled": true
    },
    {
      "id": "panel-b",
      "name": "主面板B",
      "base_url": "https://panel-b.example.com",
      "token": "token-b",
      "enabled": true
    }
  ],
  "target_type": "codex",
  "provider": "",
  "workers": 100,
  "quota_workers": 100,
  "delete_workers": 20,
  "close_workers": 20,
  "enable_workers": 20,
  "timeout": 10,
  "retries": 1,
  "weekly_quota_threshold": 99,
  "primary_quota_threshold": 99,
  "auto_enabled": false,
  "auto_interval_minutes": 30,
  "auto_action_401": "仅标记",
  "auto_action_quota": "关闭",
  "auto_keep_active_count": 0,
  "auto_allow_scan_closed": false,
  "auto_recover_quota_reset": false,
  "standby_output": "standby_accounts.json",
  "web_login_username": "",
  "web_login_password": "",
  "web_totp_secret": "",
  "priority_adaptive_rotation_enabled": true,
  "priority_rotation_bucket_min_size": 50,
  "priority_rotation_bucket_max_size": 100,
  "priority_rotation_target_buckets": 7,
  "priority_discovery_injection_enabled": true,
  "priority_discovery_injection_min_per_bucket": 50,
  "priority_discovery_injection_max_per_bucket": 100,
  "priority_discovery_cooldown_enabled": true,
  "priority_discovery_cooldown_after_hours": 24,
  "priority_discovery_cooldown_max_days": 6,
  "priority_write_limit_enabled": true,
  "priority_write_limit_per_day": 2,
  "priority_write_limit_window_hours": 24,
  "risk_guard_enabled": true,
  "risk_guard_touch_limit_per_day": 3,
  "risk_guard_touch_window_hours": 24,
  "risk_guard_circuit_min_checked": 20,
  "risk_guard_degrade_ratio_percent": 35,
  "risk_guard_circuit_ratio_percent": 60,
  "risk_guard_cooldown_minutes": 360,
  "risk_guard_degraded_discovery_limit": 5,
  "risk_guard_degraded_workers": 1,
  "risk_guard_quarantine_days": 3,
  "risk_guard_canary_enabled": true,
  "risk_guard_canary_size": 5,
  "risk_guard_canary_min_candidates": 20,
  "risk_guard_canary_bad_ratio_percent": 40,
  "auto_task_jitter_enabled": true,
  "auto_task_jitter_min_seconds": 30,
  "auto_task_jitter_max_seconds": 300,
  "auto_discovery_quota_probe_enabled": true,
  "auto_discovery_quota_probe_interval_minutes": 240,
  "auto_discovery_quota_probe_limit": 25,
  "auto_discovery_quota_probe_workers": 2,
  "auto_discovery_quota_probe_min_age_hours": 6,
  "auto_discovery_quota_probe_retry_hours": 24,
  "auto_discovery_quota_probe_min_cooldown_days": 0
}
```

说明：

- `token` 与 `cpa_password` 兼容，建议只维护 `token`
- `panels` 留空时继续按顶层 `base_url` / `token` 走单面板兼容模式
- `panels` 非空时，Web 模式会按面板聚合视图与批量动作；每个面板项可以单独覆写 `target_type`、`provider`、自动巡检参数等字段
- 多面板模式下，如果面板项没有单独指定 `output` / `quota_output` / `active_quota_output` / `standby_output`，Web 模式会自动按面板 `id` 给这些文件名加后缀，避免互相覆盖
- `web_login_username` 和 `web_login_password` 都留空时，Web 模式按免登录运行
- 只填其中一个登录字段时，系统会降级为免登录并给出提示
- `web_totp_secret` 留空时表示不启用二步验证；填写后，登录时除账号密码外还必须输入 6 位验证器动态码
- `web_totp_secret` 使用 Base32 共享密钥，兼容 Google Authenticator、Microsoft Authenticator、1Password 等常见 TOTP 应用
- Web 界面会兼容旧配置，不要求你手动迁移已有文件

## CPA 优先级与分桶策略

本项目会把本地状态库中的健康凭证同步到 CPA auth-file 的 `priority` 字段。CPA 通常会优先选择高 `priority` 的凭证；如果同一优先级下账号过少，就容易出现少数凭证被反复命中的问题。当前策略的目标是：**让同一精确优先级尽量有一批账号一起分担流量**。

核心规则：

- 401 凭证保持启用但沉到最低优先级，由 CPA 持续接管刷新/AT 恢复；额度耗尽凭证沉到低优先级层。
- 健康凭证包含两类：
  - 已知 `reset_at` 的健康凭证；
  - 缺少 `reset_at`、但未停用、非备用、非 401、非额度耗尽的待发现凭证。
- 健康凭证会按 `reset_at`、本地更新时间、最后看到时间排序。
- 排序后按数量分桶，每个精确 `priority` 默认约 50～100 个凭证。
- 健康总量较小时自动收缩桶数量；总量较大时允许超过 7 桶，但仍尽量保证每桶不超过 100 个。
- 待发现凭证会直接参与健康分桶，但仍保留原始 `priority_group=reset_at_missing`，Web 统计中会显示为“发现-D0 / 发现-D1 …”，便于后续识别与恢复。
- 待发现凭证第一次进入 D 桶时会记录入桶时间；如果之后仍没有拿到 `reset_at`，默认每 24 小时后移一档（例如 D0 -> D1 -> D2 …，最多 6 天），避免它长期停留在前排被反复命中。
- 对已入 D 桶但仍无 `reset_at` 的待发现凭证，自动调度会做“慢探测”：默认每 4 小时每面板最多取 25 个，低并发查询额度；每个账号默认至少隔 24 小时才会再次探测，避免反复打同一凭证。
- Web 账号列表的“状态筛选”提供“发现入轮询”和“发现冷却/后移”，用于快速查看已经参与轮询、以及已经触发逐日降温的待发现凭证。

默认配置：

```json
{
  "priority_adaptive_rotation_enabled": true,
  "priority_rotation_bucket_min_size": 50,
  "priority_rotation_bucket_max_size": 100,
  "priority_rotation_target_buckets": 7,
  "priority_discovery_injection_enabled": true,
  "priority_discovery_injection_min_per_bucket": 50,
  "priority_discovery_injection_max_per_bucket": 100,
  "priority_discovery_injection_slots_per_bucket": 1,
  "priority_discovery_cooldown_enabled": true,
  "priority_discovery_cooldown_after_hours": 24,
  "priority_discovery_cooldown_max_days": 6,
  "priority_write_limit_enabled": true,
  "priority_write_limit_per_day": 2,
  "priority_write_limit_window_hours": 24,
  "risk_guard_enabled": true,
  "risk_guard_touch_limit_per_day": 3,
  "risk_guard_touch_window_hours": 24,
  "risk_guard_circuit_min_checked": 20,
  "risk_guard_degrade_ratio_percent": 35,
  "risk_guard_circuit_ratio_percent": 60,
  "risk_guard_cooldown_minutes": 360,
  "risk_guard_degraded_discovery_limit": 5,
  "risk_guard_degraded_workers": 1,
  "risk_guard_quarantine_days": 3,
  "risk_guard_canary_enabled": true,
  "risk_guard_canary_size": 5,
  "risk_guard_canary_min_candidates": 20,
  "risk_guard_canary_bad_ratio_percent": 40,
  "auto_task_jitter_enabled": true,
  "auto_task_jitter_min_seconds": 30,
  "auto_task_jitter_max_seconds": 300,
  "auto_discovery_quota_probe_enabled": true,
  "auto_discovery_quota_probe_interval_minutes": 240,
  "auto_discovery_quota_probe_limit": 25,
  "auto_discovery_quota_probe_workers": 2,
  "auto_discovery_quota_probe_min_age_hours": 6,
  "auto_discovery_quota_probe_retry_hours": 24,
  "auto_discovery_quota_probe_min_cooldown_days": 0
}
```

字段说明：

- `priority_adaptive_rotation_enabled`：启用健康凭证自适应数量分桶。建议保持开启。
- `priority_rotation_bucket_min_size`：希望每个轮询桶至少承载多少健康凭证，默认 `50`。
- `priority_rotation_bucket_max_size`：希望每个轮询桶最多承载多少健康凭证，默认 `100`。
- `priority_rotation_target_buckets`：健康总量合适时优先切成多少个前置桶，默认 `7`，对应 D0～D6。
- `priority_discovery_injection_*`：兼容旧的发现层注入参数；当自适应分桶开启时，健康待发现凭证已经直接参与分桶，这组参数主要作为关闭自适应分桶后的 fallback。
- `priority_discovery_cooldown_enabled`：启用待发现凭证逐日降温，默认开启。
- `priority_discovery_cooldown_after_hours`：待发现凭证入 D 桶后仍无 `reset_at`，每隔多少小时后移一档，默认 `24`。
- `priority_discovery_cooldown_max_days`：最多后移多少档，默认 `6`，对应从 D0 逐日退到 D6。
- `priority_write_limit_enabled`：启用非紧急 priority 写回限速，默认开启。
- `priority_write_limit_per_day`：同一账号在限速窗口内最多写回几次 priority，默认 `2`。
- `priority_write_limit_window_hours`：priority 写回限速窗口，默认 `24` 小时。401 / 额度耗尽 / 额度恢复等保护性变更会绕过限速。
- `risk_guard_enabled`：启用风控保护模式，默认开启。
- `risk_guard_touch_limit_per_day` / `risk_guard_touch_window_hours`：单账号主动探测触达上限，默认 24 小时最多 3 次；保护性复查不受此限制但仍记录触达。
- `risk_guard_circuit_min_checked` / `risk_guard_degrade_ratio_percent` / `risk_guard_circuit_ratio_percent`：当单轮检测样本足够且异常比例升高时自动降速或熔断，默认 20 个样本、35% 降速、60% 熔断。
- `risk_guard_cooldown_minutes`：降速/熔断持续时间，默认 `360` 分钟。
- `risk_guard_degraded_discovery_limit` / `risk_guard_degraded_workers`：降速期间发现层慢探测最多 `5` 个、并发 `1`。
- `risk_guard_quarantine_days`：疑似 deactivated / credential issue / security challenge 的账号短期隔离天数，默认 `3` 天。
- `risk_guard_canary_enabled` / `risk_guard_canary_size` / `risk_guard_canary_min_candidates` / `risk_guard_canary_bad_ratio_percent`：大批量检测先跑小批次 canary，默认候选数达到 `20` 时先测 `5` 个；canary 异常比例达到 `40%` 则停止本轮并进入降速/熔断。
- `auto_task_jitter_enabled` / `auto_task_jitter_min_seconds` / `auto_task_jitter_max_seconds`：自动任务写入下一次执行时间时追加随机错峰，默认 `30~300` 秒，避免多面板/多任务固定秒点同时触发。
- `auto_discovery_quota_probe_enabled`：启用发现层缺 `reset_at` 慢探测，默认开启。
- `auto_discovery_quota_probe_interval_minutes`：慢探测自动任务间隔，默认 `240` 分钟（4 小时）。
- `auto_discovery_quota_probe_limit`：每次每面板最多探测多少个候选，默认 `25`。
- `auto_discovery_quota_probe_workers`：慢探测并发，默认 `2`，建议保持低并发。
- `auto_discovery_quota_probe_min_age_hours`：入 D 桶至少多久后才允许慢探测，默认 `6` 小时。
- `auto_discovery_quota_probe_retry_hours`：同一账号探测后仍无 `reset_at`，至少间隔多久才允许再探，默认 `24` 小时。
- `auto_discovery_quota_probe_min_cooldown_days`：只探测已逐日降温到指定天数的发现层账号，默认 `0`，即进入 D 桶并满足年龄后即可被抽样。

同步方式：

- Web 自动调度会按 `auto_priority_sync_enabled` / `auto_priority_sync_hour` / `auto_priority_sync_minute` 每日同步优先级。
- `priority_sync.py plan` 可生成同步计划并写入本地状态库。
- `priority_sync.py apply --yes` 通过 CPA 管理端 API 写回 auth-file priority。
- `priority_sync_ssh.py apply --yes --priority-only` 可在配置了服务器 SSH 信息时快速写回远端 auth-file。


## Codex Token 早救守护（CPA 更新不失效）

不要把 Codex token 早救逻辑改进 `cli-proxy-api` / CPA 容器内部：CPA 镜像经常更新，容器内改动容易丢失。当前方案放在 **CliproxyAccountCleaner 运维层**，通过 SSH 安装到宿主机 `/opt/cliproxy/bin` 和 `/etc/cron.d`，独立于 CPA 镜像，CPA 更新后仍然生效。

目标策略：**提前巡检 + 单线程刷新 + 小批 canary + 失败熔断 + 坏账号隔离**。

文件：

- `token_rescue_guard.py`：运行在 CPA 宿主机上的实际守护脚本，只读取/写入 auth JSON，不打印 token。
- `token_rescue_guard_ssh.py`：从 Cleaner 侧通过 SSH 安装、扫描、启用 cron、手动运行。

默认安全参数：

- `--threshold-days 3`：只处理 3 天内过期或缺失过期时间的活跃 Codex 账号。
- `--include-disabled` / `--disabled-only` / `--force-all`：手动急救大批死亡账号时使用；Web 的“死亡账号强救”会自动使用 `--disabled-only --force-all`，只尝试已停用账号。
- `--min-refresh-age-hours 24`：防重复刷新；跳过最近 24 小时内已成功刷新或已尝试急救的账号。Web 默认值为 `24`，需要立即重试时可临时改为 `0`。
- `--name <账号名>`：只急救指定账号；Web 的“急救选中账号”会按选中行传入。
- `--canary-size 5`：每轮先刷新 5 个 canary。
- `--canary-fail-ratio-percent 30` / `--canary-danger-fail-limit 2`：canary 失败率过高或危险失败达到阈值，立即熔断。
- `--max-batch 50`：canary 通过后，每轮最多继续单线程刷新 50 个。
- `--sleep 0.5`：账号之间固定间隔，避免并发/重放。
- `--batch-danger-fail-limit 3`：批处理中危险失败达到阈值就停。
- `--refresh-interval-seconds 3600`：给 Codex auth 文件写入 1 小时刷新窗口，避免 CPA 默认多天提前批量刷新。

危险失败会自动隔离：

- `refresh_token_reused`
- `refresh_token_invalidated`
- `app_session_terminated`
- HTTP 401 类 refresh 失败

隔离会写入：

```json
{
  "disabled": true,
  "refresh_health": "refresh_token_invalid_or_reused"
}
```

常用命令：

```bash
# 安装到所有已配置 CPA 宿主机，不触发刷新
./token_rescue_guard_ssh.py install

# 只扫描，不触发刷新/写入 token
./token_rescue_guard_ssh.py scan --threshold-days 3

# 启用两小时一次的自动早救 cron（会 canary + 熔断 + 隔离）
./token_rescue_guard_ssh.py cron --yes --cron-minute 17 --cron-hour '*/2'

# 查看脚本与 cron 是否已安装
./token_rescue_guard_ssh.py status

# 手动执行一轮真实早救，必须显式 --apply --yes
./token_rescue_guard_ssh.py run --apply --yes --threshold-days 3 --canary-size 5 --max-batch 50

# 大批账号已经死亡时，只强救当前面板的已停用账号（仍然会 canary + 熔断）
./token_rescue_guard_ssh.py run --panel panel-d --apply --yes --include-disabled --disabled-only --force-all --canary-size 5 --max-batch 50

# 接管一批新进来的活跃账号：即使没到期也分批强制刷新，但跳过最近 24 小时已处理账号
./token_rescue_guard_ssh.py run --panel panel-d --apply --yes --force-all --min-refresh-age-hours 24 --canary-size 5 --max-batch 50
```

Web 急救入口：

- “扫描候选”：只看当前面板候选，不触发刷新。
- “早救当前面板”：当前面板按阈值提前刷新，成功写回新 access/id/refresh token。
- “接管强刷当前面板”：无视 token 到期时间，按本次上限慢速单线程刷新活跃账号；配合“防重复小时”可把新进账号分批接管。
- “死亡账号强救”：只对已停用/死亡账号强制刷新；可救回的会恢复启用，不可救的会继续隔离并记录 `refresh_health`。
- “急救选中账号”：展开手动操作并勾选账号后，只刷新选中的账号。

远端报告位置：

- `/opt/cliproxy/logs/token-rescue-guard/cpa-token-rescue-guard-*.json`
- `/opt/cliproxy/logs/cpa-token-rescue-guard.log`
- 写入前备份：`/opt/cliproxy/backups/token-rescue-guard/<run_id>/`

## 二步验证配置

如果你已经启用了网页登录账号密码，可以继续通过 `web_totp_secret` 为 Web 登录增加验证器动态码。

启用步骤：

1. 生成一串 Base32 格式的共享密钥，例如：

```text
JBSWY3DPEHPK3PXP
```

2. 将它写入 `config.json`：

```json
{
  "web_login_username": "admin",
  "web_login_password": "your-password",
  "web_totp_secret": "JBSWY3DPEHPK3PXP"
}
```

3. 在验证器中手动录入，或使用如下格式的 `otpauth://` 链接导入：

```text
otpauth://totp/CliproxyAccountCleaner:admin?secret=JBSWY3DPEHPK3PXP&issuer=CliproxyAccountCleaner
```

4. 重启服务后，登录页会自动显示“动态码”输入框。此时登录需要同时提供：

- 账号
- 密码
- 验证器当前显示的 6 位动态码

注意：

- `web_totp_secret` 只影响 Web 登录，不影响你对下游 CPA 面板使用的 `token`
- 如果 `web_totp_secret` 配置格式错误，系统会降级为仅密码登录，并在登录页给出提示
- 当前版本暂未提供网页内生成二维码或绑定验证器的管理界面，启用动作通过配置文件完成

## 自动巡检配置

GUI、CLI、Web 共用以下行为：

- `auto_enabled`：是否保持自动巡检长期启用；Web 模式重启后会按这个值自动恢复
- `auto_interval_minutes`：自动巡检间隔（分钟）
- `auto_action_401`：401 账号自动处理方式固定为 `仅标记`（不停用/不删除，最低优先级，由 CPA 接管并持续尝试恢复 AT）
- `auto_action_quota`：额度耗尽账号自动处理方式，支持 `关闭` / `删除` / `仅标记`
- `auto_keep_active_count`：活跃账号目标数，`<= 0` 视为不限制
- `auto_allow_scan_closed`：备用池不足时，是否允许从已关闭账号补位
- `auto_recover_quota_reset`：当额度耗尽账号记录了 `reset_at`，并且自动巡检处于等待阶段时，是否在重置时间到点后自动尝试恢复
- `priority_write_limit_*`：非紧急 priority 写回限速；默认同一账号 24 小时最多写 2 次，401 / 额度耗尽 / 额度恢复绕过
- `risk_guard_*`：风控保护模式；提供面板熔断、自动降速、单账号触达上限、短期隔离和大批量 canary 小批次保护
- `auto_task_jitter_*`：自动任务随机错峰，避免多面板在固定秒点同时打到 CPA 管理端
- `auto_discovery_quota_probe_*`：发现层缺 `reset_at` 慢探测参数；默认 4 小时一次、每面板 25 个、低并发、单账号 24 小时冷却

补充说明：

- 在多面板 Web 模式下，上述自动巡检参数默认对每个面板分别生效
- 如果某个面板项里单独填了这些自动巡检字段，则该面板优先使用自己的值
- 自动恢复不会高频轮询整池账号，而是只盯住已知的 `reset_at` 时间点，在到点后约 1 分钟尝试恢复；失败账号会退避一段时间后再试
- 发现层慢探测不会全量扫账号池，只从“已入 D 桶、仍缺 `reset_at`、未 401、未额度低层、非备用、未停用、满足入桶年龄/重试间隔”的账号中小批量抽取。

Web 自动调度核心流程：

1. 默认不主动执行大规模联合检测；大巡检和主动 401 巡检默认关闭，仅保留手动入口。
2. 高频小任务只读取 CPA 自己标记的“有问题凭证”，按策略处理 401 / 额度异常。
3. 已知 `reset_at` 的额度低层账号到点后，才执行小范围恢复检查。
4. 发现层缺 `reset_at` 账号只按慢探测参数小批量查询额度，目标是补齐 reset 时间。
5. 每日执行一次 priority-only 同步，把数量分桶、发现层降温和额度低层状态写回 CPA。

## Docker 部署

### Docker Compose

先准备本地配置文件：

```powershell
Copy-Item .\config.example.json .\config.json
```

然后启动：

```bash
docker compose up -d --build
```

访问：

```text
http://127.0.0.1:8765
```

停止：

```bash
docker compose down
```

### 纯 Docker

构建镜像：

```bash
docker build -t cliproxy-account-cleaner:latest .
```

运行容器：

```bash
docker run -d ^
  --name cliproxy-account-cleaner ^
  -p 8765:8765 ^
  -v %cd%/config.json:/app/config.json ^
  cliproxy-account-cleaner:latest
```

Linux/macOS 请把 `%cd%` 改为 `$(pwd)`。

说明：

- 镜像构建阶段会把 `config.example.json` 放到容器内作为默认 `config.json`
- 生产环境建议通过挂载真实 `config.json` 覆盖

## 常见操作流程

### Web / GUI

1. 刷新账号列表
2. 执行 401、额度或联合检测
3. 根据结果关闭、恢复、删除或调整备用池

### CLI

1. 启动 `CliproxyAccountCleaner_cli.py`
2. 在主菜单选择检测动作
3. 需要自动巡检时进入自动巡检状态界面

## 常见问题

### 启动报 `config.json 格式错误`

- 检查 JSON 语法
- 建议使用 UTF-8 保存
- 当前版本已兼容 UTF-8 BOM

### Docker 容器里不能用桌面模式

这是预期行为。容器环境通常没有 `tkinter` 和桌面系统，请使用默认 Web 模式。

### 登录后又回到登录页

- 检查浏览器是否拦截 Cookie
- 检查系统时间是否异常
- 确认 `web_login_username` / `web_login_password` 配置完整

## 使用建议

- 删除前务必二次确认，删除不可恢复
- 不要把真实 `config.json` 提交到仓库
- 生产环境请修改网页登录默认口令或留空关闭登录
- 建议配合反向代理启用 HTTPS

### 请求打赏 10LDC

https://credit.linux.do/paying/online?token=0a1672d8210f616307549945132ac09489624ff61e81f67c0e23376df72bc37e

## 合规与免责声明

本工具仅用于运维与测试场景。请确保你的使用行为符合平台条款及当地法律法规。

本软件为免费软件，请勿出售；如果你在其他地方购买，请申请退款。
