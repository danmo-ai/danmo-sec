# 系统总体架构

状态：Accepted

## 架构分层

### 控制面

负责身份、租户、项目、资产、Engagement、策略、扫描状态、Finding、证据、报告、集成和审计。控制面是无模型业务权威。

### Agent 面

内嵌 danmo-agent，负责代码理解、计划、工具选择、子 Agent 协调、结果分析和修复建议。Agent 可以提出动作，但不能自行批准动作。

### 执行面

承载代码读取、静态扫描、网络验证、修复和报告任务。M0 只有本地只读代码 Worker；主动 Worker 在 M1 引入。

### 数据面

PostgreSQL 保存业务事实；danmo-agent SQLite RunStore 保存推理运行和 Checkpoint；S3 兼容对象存储在 M1 保存大型证据与报告。

## 依赖方向

```text
domain
  ↑        ↑
policy   findings
  ↑        ↑
  └── agent-runner / orchestration / integrations ── control-api / cli
```

约束：

- domain 不依赖 Axum、SQLx、danmo-agent 或具体云厂商。
- policy 只依赖领域类型，不知道 HTTP 和数据库。
- agent-runner 不拥有 Scan/Finding 状态。
- control-api 负责组合依赖，不把业务规则写进 Handler。
- CLI、Web 和未来 danmo-work 插件都只是同一 API 的消费者。

## 关键边界

1. **业务状态与推理状态分离。** Scan 是否完成由控制面决定，不能由最后一段模型文本决定。
2. **权限与模型分离。** 工具列表、目标范围、有效期和审批都由宿主校验。
3. **只读与写入 Worker 分离。** 未来修复 Worker 不能复用主动验证凭证。
4. **证据与结论分离。** Finding 必须保留证据等级和来源，模型不能提升证据等级。
5. **租户边界贯穿所有层。** 身份、数据库、对象键、缓存、日志和任务都必须带租户范围。

## 技术方向

- Rust + Axum 控制面。
- PostgreSQL 业务数据库。
- danmo-agent EmbeddedAgent 运行时。
- OCI Worker；企业主动验证优先 Kubernetes Job/microVM。
- REST + SSE，异步扫描使用 202 和持久任务 ID。
- SARIF 2.1.0 作为代码扫描互操作格式。

具体替代方案和决策原因见 ADR。

## Open questions

- Web 控制台采用 Vue 3 + dq-ui；Native 入口复用 Danmo Work，见 ADR 0006。
- PostgreSQL 队列能否满足初期规模，通过负载评测后再决定是否引入 NATS JetStream。
