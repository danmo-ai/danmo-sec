# 控制面与执行面

状态：Proposed（M0 编排、启动恢复和 PostgreSQL Scan Fencing 已验证；远程 Worker 待实现）

## 控制面模块

- Identity：OIDC、Service Account、组织与角色。
- Catalog：Project、Repository、Asset 和 Integration。
- Engagement：授权范围、环境、时间窗和 Rules of Engagement。
- Orchestrator：Scan 状态机、租约、重试、取消和预算。
- Findings：指纹、去重、分诊、状态和报告。
- Policy：动作、目标、审批和生产限制。
- Audit：安全相关操作的追加事件。
- Model Governance：模型准入、租户额度、成本和数据策略。

## M0 执行模型

M0 允许控制面进程内嵌 Agent Runtime，但文件系统仅开放配置的 Repository Root。该部署形态用于单组织或可信自托管环境。

M0 不宣称远程多租户执行隔离。对外多租户服务前，代码 Worker 也必须迁移到独立容器/Job。

## M1 Worker 分类

- Analysis Worker：源码只读，无业务网络。
- Validation Worker：仅连接授权目标，禁止访问控制面和其他租户。
- Remediation Worker：只写临时分支，无主动验证凭证。
- Report Worker：读取脱敏结构化结果，无仓库写权限。

## Worker 基线

- 非 root、只读 RootFS、drop capabilities。
- CPU、内存、PID、磁盘、执行时间和请求预算。
- 临时凭证按 Scan 注入，任务结束即失效。
- 禁止挂载宿主机 Docker Socket。
- 网络默认拒绝，只有明确规则才放行。
- 所有输出经过大小限制、类型校验和 Secret 脱敏。

## 调度与恢复

M0 优先 PostgreSQL 任务记录和租约，避免过早引入消息系统。

要求：

- 一个 Scan 只有一个有效执行租约。
- 租约有心跳和过期时间。
- 重试创建新的 Attempt，不覆盖历史。
- 副作用按 Attempt + Tool Call + Idempotency Key 记录。
- 调度器重试不能绕过重新授权。
- 用户取消优先于重试。

## 高可用演进

只有当评测证明 PostgreSQL 队列成为瓶颈时，才引入 NATS JetStream 等专用层。控制面保持无状态，Worker 水平扩展，数据库与对象存储采用企业既有 HA 能力。

## Open questions

- 单机开发是否使用进程内 Worker，企业生产是否强制 Kubernetes。
- 对强隔离需求是否提供 microVM；默认不在 M1 同时支持两种复杂后端。
