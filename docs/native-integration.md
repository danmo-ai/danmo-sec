# Danmo Work Native 集成

状态：Verified（真实 Work 进程专家委派与 MCP；egui 桌面 UI 操作待验收）

## 架构

Danmo Work Native 通过内置 `danmo-sec` 专家插件连接独立 Danmo Sec 控制面。插件只包含专家、Skill 和 stdio MCP 绑定，不保存 Finding、Scope 或 Token 的另一份副本。

Danmo Sec 在 `danmo-sec-cli` package 同时提供：

- `danmo-sec-cli`：用户 CLI。
- `danmo-sec-mcp`：stdio JSON-RPC/MCP 桥接。

## MCP 工具

- `project_list` / `project_create`
- `engagement_create`
- `scan_list` / `scan_start` / `scan_get` / `scan_cancel`
- `finding_list`
- `audit_list`
- `sarif_get`
- `intelligence_source_list` / `intelligence_sync`
- `advisory_list` / `advisory_get`
- `inventory_refresh` / `exposure_list`
- `finding_triage` / `remediation_link`
- `retest_start` / `retest_list` / `retest_resolve`

在 Work 中完整名称为 `mcp_danmo_sec_<action>`。

## 本地启动

```bash
cargo build -p danmo-sec-cli
export PATH="/absolute/path/to/danmo-sec/target/debug:$PATH"
```

启动 Danmo Sec Server 后，`danmo-sec-mcp` 默认使用 `SEC_SERVER_URL=http://127.0.0.1:7901`。内置 `mcp.json` 不固定该值，可在启动 Work 前显式设置 `SEC_SERVER_URL` 指向其他 Loopback 或企业地址。

身份与 CLI 共用环境变量：

- OIDC：`SEC_ACCESS_TOKEN`
- 本机开发：`SEC_ORGANIZATION_ID`、`SEC_SUBJECT`、`SEC_ROLES`

内置 `mcp.json` 不包含 Token。生产桌面集成仍需完成符合企业凭证策略的注入和实机验收。

## 协作边界

- 临时本地代码审查继续使用 Work 的 `security-reviewer`。
- 需要组织级持久 Scan、Finding、Audit 或 SARIF 时委派 `danmo-sec`。
- Danmo Sec M0 仅被动只读审查，不用 Shell/HTTP 模拟主动验证。
- 专家不修改代码；Finding 报告后由 Team 委派 Implementer 修复。`not_observed` 不自动解决，只有带 Reviewer 证据的 `retest_resolve` 才进入 resolved。

## 验证证据

- MCP initialize/tools/list/错误结构单元测试。
- 真实 stdio 进程调用 `scan_list` 并读取 Smoke Scan。
- Work 内置资源同步测试确认插件、专家、Skill 和 MCP 配置。
- `python3 scripts/smoke_work_native.py` 启动隔离 Work Home、真实 Work Server 和随机端口 Danmo Sec/PostgreSQL，验证内置插件、21 个工具发现、`team → danmo-sec` 专家委派、Skill 读取、一次权限审批及真实项目查询。
- 该验收使用独立 Mock Provider 和显式开发身份，不读取 Work 凭证，不评估真实模型质量。

尚未执行 egui 桌面窗口中的真实操作、跨端修复和生产 OIDC 凭证注入验收。