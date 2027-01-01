# 授权与策略设计

状态：Proposed（纯策略内核已通过单元测试，HTTP/Worker 集成待实现）

## 两种授权必须分开

1. **产品授权**：用户是否有权管理项目、创建扫描、查看 Finding 或批准动作。
2. **目标授权**：企业是否获准测试某个资产，以及允许什么测试方式。

拥有管理员角色不代表自动获得对任意生产目标的攻击授权。

## 产品角色

- Owner：项目、集成和策略管理。
- Security Operator：Engagement、Scan 和执行操作。
- Reviewer：Finding 分诊、风险处置和报告复核。
- Developer：查看授权项目结果、接收修复任务。
- Auditor：按权限读取审计与报告，不执行扫描。

角色只是基线；项目、环境和资产通过 ABAC 进一步限制。

## 策略输入

每次动作至少校验：

- Actor、Organization、Project。
- Engagement、Environment、Scope Version。
- Action、Target、工具参数摘要。
- 当前时间、有效期、预算和审批。
- Scan 状态、取消状态和 Worker 能力。

## 动作分级

- `code_read`：只读仓库。
- `static_scan`：不产生目标网络流量的静态工具。
- `network_probe`：授权只读网络请求。
- `state_changing_validation`：可能改变测试目标状态。
- `source_write`：仅临时修复分支。
- `external_write`：创建 PR、Jira 或通知。

M0 只允许前两种，且不注册主动或写入工具。

## 审批语义

- 审批绑定组织、Scan、动作、目标和参数 Hash。
- 审批包含审批人、理由和过期时间。
- Scope、目标或关键参数改变后审批失效。
- 不用“本会话永久允许”覆盖高风险动作。
- 审批等待和取消都由持久事件证明，不能只存在内存。

## 网络策略

- 默认拒绝，Allowlist 优先于模型选择。
- Exclude 规则优先于 Include。
- 域名匹配需要精确边界，不能用字符串 suffix 欺骗。
- 每次 Redirect 和 DNS Resolution 重新校验。
- 内网、Loopback、Link-local 和 Metadata 地址需要明确资产授权。
- 网络 Broker 记录请求预算、速率和取消状态。

## 策略实现要求

- Policy 为纯领域模块，可脱离 HTTP/数据库测试。
- 工具 Handler 在执行前再次调用 Policy，不能只依赖 API 创建 Scan 时的一次检查。
- 策略错误返回稳定机器码，但不泄露其他租户资源是否存在。
- 默认 fail closed；未知动作、环境和状态全部拒绝。
