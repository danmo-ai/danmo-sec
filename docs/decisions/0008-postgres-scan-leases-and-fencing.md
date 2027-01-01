# ADR 0008：PostgreSQL Scan 租约与单调 Fencing Token

状态：Accepted  
日期：2026-12-31

## 背景

单进程任务表和 danmo-agent 执行租约可以防止部分本地重复恢复，但无法阻止两个控制面实例同时执行同一 Scan，也无法阻止已失去执行权的旧实例晚到写入 Finding 或终态。

## 决策

在 PostgreSQL `scans` 表保存结构化 `execution_owner`、`execution_fencing_token` 和 `execution_lease_expires_at`：

- 认领在单行事务和 `FOR UPDATE` 下完成；只有无租约或已过期租约的非终态 Scan 可被认领。
- 每次认领递增 fencing token，不因实例重启或终态而复用。
- 数据库 `now()` 决定租约有效性和到期时间，避免依赖各控制面节点的本地时钟。
- Agent 执行期间按独立心跳续租；周期协调器接管过期 Scan，接管前仍执行 Engagement、Scope 和 Git HEAD 重校验。
- Worker 状态更新同时匹配 Revision、owner、token 和未过期租约。
- Finding 合并在同一数据库事务中先锁定并验证 Scan 租约，再修改 Finding 和追加审计事件。
- 终态清除 owner/到期时间，但保留单调 token。
- 用户取消是带 Revision CAS 的控制面意图，不要求调用者持有执行租约；执行 Worker 收到取消后仍须通过 fenced 写入落终态。

danmo-agent 自身的 Run 租约继续负责推理执行恢复，和控制面业务 Fencing 是两层不同职责。M0 只有只读源码工具，因此不承诺通用外部副作用的 exactly-once。

## 运行配置

- `SEC_INSTANCE_ID`：实例标识；缺省为随机 ID。
- `SEC_SCAN_LEASE_SECONDS=15`
- `SEC_SCAN_HEARTBEAT_SECONDS=5`
- `SEC_RECOVERY_INTERVAL_SECONDS=5`

不同实例应使用独立 `SEC_DATA_DIR`。同一数据目录重启用于本地 Run 恢复，不把共享 SQLite 当作生产多实例协调存储。

## 验证

- 内存 Orchestrator 测试：活租约阻止第二实例重复执行；过期后接管；恢复仍重新校验授权。
- Podman PostgreSQL：并发认领只有一个赢家、活租约互斥、续租、过期接管、token 递增、旧 Worker 状态写入和 Finding 写入均失败，新 owner 可正常写入并完成。
- 数据库故障 Smoke：扫描期间停止 PostgreSQL，`/healthz` 保持存活，`/readyz` 返回 503；重启后原 Scan 经授权和租约恢复完成。
- 完整 Mock Provider Smoke：同目录 SIGKILL 恢复之外，预先启动第二个真实 Server 进程并赋予独立 `SEC_DATA_DIR`，主进程被 SIGKILL 后由第二实例通过共享 PostgreSQL 接管同一 Scan，保持原 Revision 路径并完成；接管后的实例继续通过 SSE、MCP、Web 和 SARIF 验收。

这些证据不等于远程 Worker 隔离、数据库自身 HA 或生产滚动升级已验证。