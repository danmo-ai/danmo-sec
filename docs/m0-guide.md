# M0 运行与验证指南

状态：Implemented（Mock Provider 闭环已验证，真实模型待评测）

## 能力边界

当前可运行：

- 项目、仓库和被动 Engagement 管理。
- OIDC Bearer、组织 Claim 和基础角色授权。
- 扫描创建、幂等重放、状态查询和取消。
- 本地 Git 仓库的真实 HEAD 与干净工作区检查。
- danmo-agent 只读代码审查、版本化 Skill、Finding 合并和 SARIF 下载。
- Scan 记录 `skillVersion` / `skillHash`，Provider Snapshot 使用同一份元数据。
- Project/Engagement/Scan/Findings/Audit CLI。
- 与业务写入同一事务的追加审计事件。
- 持续漏洞情报、Advisory 别名/来源、依赖快照与项目 Exposure（详见 [漏洞情报](intelligence.md)）。

- Projects/Findings/Audit 支持 `limit`/`cursor` 与 `nextCursor`。
- Scan 使用 PostgreSQL 执行租约、心跳和 fencing token，支持过期接管并拒绝旧 Worker 写入。

尚未实现：GitHub/GitLab Webhook、主动网络验证和自动修复 PR。

## 一键纵向 Smoke

需要 Rust、Podman、Git、Python 3 和带 Ed25519 签名支持的 OpenSSH `ssh-keygen`：

```bash
python3 scripts/smoke_m0.py
```

脚本会创建临时 Git 仓库和确定性 OpenAI-compatible Mock Provider，启动隔离 PostgreSQL 与真实 Danmo Sec Server，运行 CLI 全流程；随后对 Server 发送真实 SIGKILL，先验证同数据目录重启恢复，再启动具有独立 Agent 数据目录的第二控制面实例，杀死主实例并验证共享 PostgreSQL 上的跨实例接管，还会在扫描期间停止并重启 PostgreSQL，验证 Readiness 503 和原 Scan 恢复。随后停止控制面，执行带 Ed25519 签名的 PostgreSQL/Agent SQLite 备份，验证篡改拒绝并在新容器中恢复业务数据；再运行两轮调度确认只保留最新完整备份，最后清理进程和容器。它验证系统集成，不评估真实模型质量。

存在 sibling `danmo-work` 时，可另运行 `python3 scripts/smoke_work_native.py`，验证真实 Work 进程中的内置插件、专家委派、一次权限审批、显式开发身份及随机端口 MCP 调用。该脚本使用独立 Mock Provider，不替代 egui UI 或真实模型验收。

## 手工启动

1. 启动 PostgreSQL 16，并设置 `DATABASE_URL`。
2. 配置一个允许读取仓库的绝对根目录 `SEC_REPOSITORY_ROOT`。
3. 配置模型：
   - `SEC_MODEL_BASE_URL=https://provider.example/v1`
   - `SEC_MODEL_ID=...`
   - `SEC_MODEL_API_KEY=...`（本地无认证模型可不设置）
4. 配置 `SEC_DATA_DIR=./data`；不同运行实例使用不同目录，同一目录用于该实例重启恢复。
5. 可选多实例参数：
   - `SEC_INSTANCE_ID`：缺省随机生成。
   - `SEC_SCAN_LEASE_SECONDS=15`
   - `SEC_SCAN_HEARTBEAT_SECONDS=5`
   - `SEC_RECOVERY_INTERVAL_SECONDS=5`
6. 生产模式配置：
   - `SEC_OIDC_ISSUER=https://identity.example/`
   - `SEC_OIDC_AUDIENCE=danmo-sec`
6. 启动：

```bash
cargo run -p danmo-sec-control
```

默认监听 `127.0.0.1:7901`。OIDC Token 必须包含 `sub`、`org_id`（或 `https://danmo.sec/org_id`）和 `roles` 数组。可用角色为 `owner`、`security_operator`、`reviewer`、`developer`、`auditor`。

仅本机开发可设置 `SEC_DEV_AUTH=true`，CLI 使用：

```bash
export SEC_ORGANIZATION_ID=org-demo
export SEC_ROLES=owner,security_operator,reviewer
```

Development Auth 不是认证安全边界，禁止绑定非 Loopback 地址。

## API 路由

- `POST /v1/projects`：Owner 创建项目和本地仓库。
- `GET /v1/projects`：列出当前组织项目。
- `POST /v1/projects/{id}/engagements`：Owner/Security Operator 创建被动 Engagement。
- `POST /v1/engagements/{id}/scans`：Security Operator 创建扫描，必须提供 `Idempotency-Key`。
- `GET /v1/scans/{id}`：读取扫描。
- `POST /v1/scans/{id}/cancel`：Security Operator 取消扫描。
- `GET /v1/scans/{id}/events`：持久 SSE，支持 Last-Event-ID 和终态关闭。
- `GET /v1/projects/{id}/findings`：读取 Finding。
- `POST /v1/findings/{id}/triage`：Revision 分诊。
- `GET/POST /v1/findings/{id}/remediations`：修复协作引用。
- `GET/POST /v1/findings/{id}/retests`：独立复测。
- `POST /v1/retests/{id}/resolve`：提供证据后确认解决。
- `GET /v1/projects/{id}/findings.sarif`：下载 SARIF 2.1.0。
- `GET /v1/audit-events?limit=100`：Owner/Security Operator/Reviewer/Auditor 读取追加审计事件。

## CLI 示例

```bash
cargo run -p danmo-sec-cli -- github import \
  --repository octocat/Hello-World --name hello-world

cargo run -p danmo-sec-cli -- project create \
  --name demo --repository-name api --repository-path my-app

cargo run -p danmo-sec-cli -- engagement create \
  --project PROJECT_ID --repository REPOSITORY_ID

cargo run -p danmo-sec-cli -- scan run \
  --engagement ENGAGEMENT_ID --wait

cargo run -p danmo-sec-cli -- findings sarif \
  --project PROJECT_ID --output findings.sarif

cargo run -p danmo-sec-cli -- audit list --limit 100
cargo run -p danmo-sec-cli -- scan follow --scan SCAN_ID
cargo run -p danmo-sec-cli -- intelligence sources
cargo run -p danmo-sec-cli -- intelligence sync --source osv
cargo run -p danmo-sec-cli -- advisory get --advisory CVE-2021-44228
cargo run -p danmo-sec-cli -- inventory refresh --project PROJECT_ID
cargo run -p danmo-sec-cli -- exposure list --project PROJECT_ID
cargo run -p danmo-sec-cli -- findings triage --finding FINDING_ID --status triaged --revision 1 --note "In scope"
cargo run -p danmo-sec-cli -- findings retest --finding FINDING_ID
```

仓库路径必须位于 `SEC_REPOSITORY_ROOT` 内，Git 工作区必须干净。扫描返回 202；CLI 的 `--wait` 轮询持久状态直到 completed/failed/cancelled。