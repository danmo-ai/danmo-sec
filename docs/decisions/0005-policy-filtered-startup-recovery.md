# ADR 0005：按当前授权过滤启动恢复

状态：Accepted  
日期：2026-12-31

## 背景

通用 danmo-agent recover_running() 会恢复全部本地孤儿 Run。安全产品重启时，Engagement 可能已经过期、撤销、改变 Scope，仓库 HEAD 也可能已经变化。直接恢复会违反当前授权。

## 决策

danmo-agent 新增向后兼容的 recover_running_with(predicate)。Danmo Sec 先校验领域 Scan，只允许通过校验的 Scan Command ID 恢复；被排除的孤儿 Run 关闭为失败。默认 recover_running() 行为保持不变。

M0 同时复用 danmo-agent 执行租约和恢复协议。控制面 Scan 租约与 Fencing 的后续决策见 [ADR 0008](0008-postgres-scan-leases-and-fencing.md)；两者职责不同。

## 理由

- 恢复不能绕过最新 Engagement、Scope 和仓库版本。
- 通用上游保持独立，不承载 Danmo Sec 的 PostgreSQL 或 Engagement 类型。
- 只读源码审查可以复用已有 Checkpoint，但业务完成仍由 Scan 状态机决定。

## 验证

- danmo-agent 定向过滤恢复测试和全量测试。
- Danmo Sec 运行中 Scan 恢复测试，确保不重复 start。
- Danmo Sec 过期 Engagement 负向恢复测试。
- M0 CLI/API/PostgreSQL/EmbeddedAgent Smoke。
- 真实 SIGKILL 后等待旧租约到期并重试 resume 的联合 Smoke。
