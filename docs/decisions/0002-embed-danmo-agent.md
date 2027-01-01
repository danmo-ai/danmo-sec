# ADR 0002：内嵌 danmo-agent

状态：Accepted  
日期：2026-12-30

## 背景

主动安全项目需要长程工具循环、子 Agent、模型适配、取消、审批和恢复，但不值得再开发一套通用 Agent Runtime。

## 决策

直接内嵌 danmo-agent 的 EmbeddedAgent 和相关 crate，保持上游依赖，不 fork Agent Loop。

## 理由

- 复用已验证的工具配对、审批、取消、压缩和恢复语义。
- 安全团队集中建设 Domain、Policy、Worker、Finding 和证据能力。
- 可通过宿主 ProviderFactory、WorkspaceResolver 和 ToolCatalog 保持企业边界。

## 后果

- 上游 Run/Tool 接口变化需要兼容升级。
- danmo-agent SQLite 状态与 Danmo Sec PostgreSQL 状态需要明确恢复顺序。
- 通用 Runtime 不提供企业多租户、目标授权或 Worker 隔离，这些不能省略。

## 替代方案

- 使用 Strix/PentestGPT 作为 Agent Runtime：会引入第二套 Agent 引擎和模型配置。
- 新写轻量 ReAct Loop：短期简单，但会重复恢复、审批和工具可靠性成本。
