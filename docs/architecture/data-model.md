# 领域数据模型

状态：Proposed（核心类型初版已实现，完整契约与数据库约束待评审）

## 模型原则

- 每个业务实体包含稳定 ID、创建/更新时间和必要的租户边界。
- ID 使用带类型前缀的 UUID，例如 `prj_`、`eng_`、`scn_`、`fnd_`。
- 外部枚举序列化为 `snake_case`，JSON 字段为 `camelCase`。
- 时间统一使用 UTC RFC 3339；数据库使用 timestamptz。
- 历史状态不通过覆盖旧记录丢失，关键转换保存 Event 或 Revision。

## 身份与目录

### Organization

来自企业身份系统，不能由请求 JSON 任意指定。组织拥有独立项目、策略、模型配置和数据保留规则。

### Project

属于一个 Organization，是一组仓库、资产、Engagement 和 Finding 的管理边界。

### Repository

记录代码来源、默认分支和集成信息。所有路径只能是配置根目录内的相对路径。本地仓库使用 Git HEAD + clean worktree；GitHub 快照保存外部仓库、默认分支、完整 Commit 和内容 SHA-256。当前未接入 Git Token，未来只能保存 Secret Reference。

### Asset

表示 Web、API、仓库或其他授权对象。资产 owner 和环境用于授权、路由与风险优先级。

## Engagement 与策略

### Engagement

包含项目、目标资产、环境、授权人、有效期和 Scope 版本。Engagement 撤销后，所有未开始动作必须失败。

### Scope

包含允许/排除的仓库、主机、路径和动作，以及速率、请求数和时间预算。Scope 更新产生新版本，不静默修改运行中 Scan。

### Scope Receipt

是某次 Scan 使用的不可变授权快照，包含 Engagement、Scope Hash、环境、动作、有效期和审批引用。Receipt 是校验依据，不宣称仅凭 Hash 就具有外部法律效力。

## 执行

### ScanRun

状态建议：

```text
draft → queued → running → completed
                   │         └→ completed_with_findings（是否采用待评审）
                   ├→ failed
                   ├→ cancelling → cancelled
                   └→ waiting_approval → running / cancelled / failed
```

优先避免 `completed_with_findings` 这种状态与 Finding 数量重复；是否保留需在 API 评审时统一。

### AgentRun / Attempt / ToolExecution

- AgentRun 对应 danmo-agent 推理运行。
- Attempt 表示一次领域执行尝试。
- ToolExecution 记录工具、参数摘要、策略决策、结果摘要和幂等键。
- 敏感参数默认不记录原文。

## Finding 与证据

### Finding

表示一个项目内去重后的根因，包含稳定 Fingerprint、严重度、置信度、证据等级、当前状态和负责人。

状态：

`open → triaged → fix_ready → resolved`，另有 `false_positive` 和带到期时间的 `accepted_risk`。

### FindingOccurrence

表示 Finding 在一次 Scan 中的出现，保存当次位置、证据和 AgentRun。重复扫描增加 Occurrence，而不是重写首次发现历史。

### Evidence

区分：

- `hypothesized`：候选，不进入正式 Finding。
- `code_confirmed`：代码路径、前提和影响已核实。
- `exploit_validated`：授权动态环境已验证。
- `false_positive`：已有控制或不可达。

Evidence Artifact 在 M1 进入对象存储；数据库只保存元数据、Hash、来源和保留策略。

### Remediation / Retest

修复关联分支、PR、提交和测试；复测必须引用原 FindingOccurrence 和新的执行证据。Agent 不能自行把风险标记为 accepted_risk。

## 审计与模型用量

- AuditEvent 保存操作者、动作、资源、组织、时间和必要 Diff。
- ModelUsage 保存模型、Token、费用估算和 Scan 关联，不记录完整敏感 Prompt。
- Integration 只保存外部资源 ID 与 Secret Reference。

## 存储划分

- PostgreSQL：上述业务实体、状态和索引。
- danmo-agent SQLite：模型历史、Checkpoint、工具配对和运行 Journal。
- 对象存储：大型证据、截图、报告和导出。
- 不使用 Agent Memory 作为任何业务实体的 Source of Truth。

## Open questions

- Finding 指纹是否需要引入归一化 Sink/Rule ID，而非仅路径和标题；通过跨提交评测决定。
- 风险接受与审批是否统一为 Approval 实体，待 M2 细化。
