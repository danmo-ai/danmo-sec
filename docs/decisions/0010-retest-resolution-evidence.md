# ADR 0010：复扫缺席不自动证明漏洞已修复

状态：Accepted  
日期：2026-12-31

## 背景

修复后的模型复扫可能因覆盖、提示或模型能力变化而漏掉原漏洞。如果“没有再发现”直接写 resolved，会把漏报当成修复成功。

## 决策

- Retest 使用独立 Scan 和原 FindingOccurrence/Fingerprint，不追加隐藏 Goal。
- 自动结果只有 `still_present` 和 `not_observed` 等观察状态。
- `not_observed` 不自动改变 Finding 为 resolved。
- 只有具备权限的 Reviewer 通过 `retest_resolve` 提供明确修复和回归/CI 证据后，才进入 `confirmed_resolved` 并解决 Finding。
- Scan、Retest 和 Finding 的相关状态使用 Revision、事务审计和 Scan fencing；同一事务写入关联 Scan/Retest。
- 新 Occurrence 会重新打开已解决 Finding，保留全部历史。

## 非目标

当前不实现代码写入、分支/PR 自动创建、CI 执行或动态漏洞验证。外部 CI 证据是用户提交的审计事实，不冒充 Danmo Sec 自己运行了测试。

## 验证

领域负向测试和真实 PostgreSQL 生命周期测试覆盖完整状态流、幂等、CAS、跨租户和重新打开。详见 [Finding 工作流](../finding-workflows.md)。