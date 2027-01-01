# 实施路线

状态：Living document

## 当前：M0-A 核心实现

- [x] 独立产品和 AppSec 首阶段定位。
- [x] danmo-agent 复用边界。
- [x] 控制面、Agent 面、执行面和数据面职责。
- [x] 初版安全威胁模型和授权原则。
- [x] 编码、API、测试与评测文档框架。
- [ ] 领域状态和 API 契约评审（状态机初版已实现，评审未关闭）。
- [ ] 部署形态与首批集成决策。
- [ ] M0 实施任务拆分和验收样例评审。

详细状态和证据见 [实现状态](implementation-status.md)。

## M0-A：可验证的被动审查内核

1. [x] 建立 Workspace、Rust 工具链和 CI（远端 CI 待首次推送验证）。
2. [x] 实现 Domain、Policy 和 Finding 纯模块及单元测试。
3. [x] 实现 PostgreSQL Schema、事务和租户负向测试（Podman PostgreSQL 16 通过）。
4. [x] 内嵌 danmo-agent，使用 Mock Provider 验证真实工具循环。
5. [x] 实现 Scan 状态机持久化、取消和 Finding 合并编排。
6. [x] 实现 OIDC/RBAC、REST、CLI 和 SARIF API（联合 Smoke 通过）。
6a. [x] 实现固定边界 + 版本化 Skill + 单 Scan Goal，并记录 Skill 版本/Hash。
7. [x] 实现单控制面进程恢复并复用 danmo-agent 执行租约（真实 SIGKILL 联合测试通过）。
8. [x] 实现 PostgreSQL 控制面多实例租约与 Fencing（真实数据库过期接管和旧 Worker 拒绝通过）。
9. [ ] 运行小规模真实模型评测，但不以测试 Mock 代替该步骤（Harness 已实现）。
10. [x] 实现业务写入同事务的审计事件持久化和只读 API。
11. [x] 实现 Projects/Findings/Audit 稳定游标分页。
12. [x] 实现可重放 SSE、未知 kid JWKS 刷新及 OIDC/跨租户负向 REST 测试。

## M0-B：企业试用

- [x] 漏洞情报库：六类 Connector、增量/全量、来源状态、游标和 fencing（公网验收边界见专题文档）。
- [x] 依赖快照与 Advisory→Project Exposure 双向匹配；行业 Advisory 不直接成为代码确认 Finding。

- [x] GitHub 固定 Commit 源码快照导入、RBAC、内容 Hash、扫描/恢复校验和事务审计（本地协议与真实 PG/Scan 通过；公网匿名 Rate Limit 待重试）。
- [ ] GitLab、GitHub Webhook/自动同步和私有仓库集成。
- [x] 基础 dq-ui Web 控制台（构建、单元测试和同源 Smoke 通过）。
- [x] 浏览器桌面/移动流程、基础键盘路径与 axe WCAG 自动检查（完整人工评审仍可补充）。
- [x] Danmo Work Native 集成插件与 MCP 桥接；真实 Work 进程专家委派、一次审批和开发身份注入通过（egui UI、修复与生产 OIDC 待验收）。
- 审计查询、报告导出和配置管理。
- [x] 私有部署运行手册、数据库 Readiness 和真实备份恢复验证。
- [x] 数据库停止/重启故障恢复与 Readiness 负向验证（不等于 PostgreSQL 自身 HA）。
- [x] 默认关闭的控制面 OpenTelemetry、真实 OTLP protobuf 解码测试与 Smoke 导出（Agent/模型/Worker 和生产后端待覆盖）。
- [x] OpenSSH Ed25519 备份签名、篡改拒绝、单进程调度和最新 N 份保留（真实 Smoke 通过）。
- [ ] 备份加密/异地/WORM、跨库原子恢复点和生产灾难恢复演练。
- 安全评审和试用客户反馈。

## M1：授权验证

设计并评审 Worker/Network Broker 后再写主动执行代码。所有 M1 任务必须关联威胁模型控制和靶场测试。

## M2：修复与复测

- [x] Finding Revision、分诊、负责人、风险理由与到期时间。
- [x] Work Session/Branch/Commit/PR 修复引用和审计。
- [x] 独立 Retest、Fingerprint 观察、人工证据解决与后续重开。
- [ ] Remediation Agent 临时分支、真实 CI、PR 创建和人工合并集成。

## 文档完成定义

一个专题可进入 Accepted，至少需要：

- 明确责任边界和非目标。
- 列出关键失败路径。
- 定义可测试的安全不变量。
- 说明与现有模块的依赖。
- 没有隐藏在“后续处理”里的核心阻断问题。
