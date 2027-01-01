# 核心工作流

状态：Proposed（M0 主路径已实现并通过编排测试；崩溃恢复待实现）

## M0：代码安全审查

1. 管理员创建 Project 和 Repository。
2. Security Operator 创建仅允许 `code_read/static_scan` 的 Engagement。
3. 创建 Scan 时固定 Scope Hash、仓库版本和模型配置版本。
4. Orchestrator 校验身份、租户、Engagement 和 Scan 幂等键。
5. Agent Runner 获取只读 Workspace 和最小工具集。
6. 模型读取代码并返回候选 ReviewOutcome。
7. 宿主解析、校验并过滤候选；低置信度项进入 Open Questions。
8. Findings 模块计算指纹、合并 Occurrence 并保存证据等级。
9. Scan 进入 completed，报告模块生成 JSON/SARIF。
10. 写入审计事件，释放 Workspace 和短期资源。

任何失败都要保存可诊断但脱敏的原因；不能把部分模型输出伪装成完整扫描。

## M1：授权动态验证

1. 资产 owner 创建或确认 Engagement。
2. 预检验证目标、环境、凭证、模型政策与 Worker 能力。
3. Code Analyst 只提交需要验证的候选。
4. Policy Engine 对每个主动工具调用检查 Scope 和预算。
5. 高风险动作生成绑定具体参数的 Approval。
6. Validation Worker 执行并产生带 Hash 的证据。
7. 重定向、DNS 变化、授权过期或取消会立即停止后续动作。
8. 只有验证模块能写入 `exploit_validated` 证据等级。

默认禁止生产真实利用；非破坏性只读检查是否允许生产，需要独立策略和客户明确配置。

## M2：修复与复测

1. Reviewer 对 Finding 分诊并指定 owner。
2. Remediation Agent 在临时分支创建最小补丁和回归测试。
3. 常规 CI 与专项安全测试均通过后，才创建或更新 PR。
4. 人工审核并合并；Agent 不默认持有合并权限。
5. Retest 使用原始 Occurrence 的授权和证据要求。
6. 复测通过才进入 resolved；失败重新打开并保留历史。

## 取消与异常

所有阶段支持：

- 用户主动取消。
- 授权过期或撤销。
- Worker 失联和租约过期。
- 模型限流、工具超时与输出无效。
- 数据库提交失败后的恢复。

取消是显式领域操作，不等于停止显示 SSE。恢复后不得重复创建 PR、重复发送已确认请求或覆盖较新的 Finding 状态。

## Open questions

- 扫描失败但已产生高置信度 Finding 时，Scan 状态和部分报告语义。
- 长时间等待审批是否暂停租约，或释放 Worker 后生成新 Attempt。
