# 编码规范

状态：Accepted baseline，随实现持续细化

## 1. 原则

- 正确性、租户隔离和授权优先于抽象优雅。
- 优先简单模块和显式数据流，避免为未知需求建立框架。
- 安全不变量必须由类型、状态机、数据库约束或工具校验表达，不能只写在注释/Prompt。
- 每个异步任务必须定义所有者、取消、超时和错误归宿。
- 不用 Mock 测试替代真实环境验收，但也不让所有单元测试依赖外部服务。

## 2. Workspace 与命名

初始 Rust crate 约定：

- `danmo-sec-domain`：纯领域类型和校验。
- `danmo-sec-policy`：动作、目标和 Scope 授权。
- `danmo-sec-findings`：指纹、合并、报告。
- `danmo-sec-agent`：danmo-agent 组合和只读 Workspace。
- `danmo-sec-control`：Store、Orchestrator、OIDC、REST。
- `danmo-sec-cli`：API 客户端。

模块名使用名词，不用 `utils`、`common` 或 `helpers` 堆积无关逻辑。只有跨两个以上模块且稳定的能力才抽共享模块。

Rust 代码遵循标准命名；公开类型和错误信息使用英文。产品文档和提交说明保持团队约定语言。

## 3. 依赖规则

- Domain 不得依赖 Web、数据库、模型客户端和文件系统。
- Policy 不得读取环境变量或当前系统时间而不显式注入；时间作为参数传入。
- Handler 不直接拼 SQL，不直接执行 Agent 工具。
- Agent Runner 不直接更新 Finding 业务状态。
- Store 实现负责持久化，不负责模型推理。
- 跨层传递使用明确类型，不传递任意 `serde_json::Value`；仅外部载荷的受控边界可使用 Value。

## 4. 错误处理

- Library 使用 `thiserror` 定义可分类错误。
- 内部使用 Result，不在可恢复路径使用 panic/unwrap/expect。
- 锁中毒、启动依赖缺失等真正不可继续的情况必须清楚记录并终止，不得吞掉。
- API 在最外层统一映射状态码和稳定机器码。
- 对跨租户 NotFound 与 Forbidden 使用防资源枚举策略。
- 错误文本不携带 Token、源码全文、SQL 参数或敏感目标详情。
- 重试只用于明确的瞬时错误；授权、校验和解析错误不得盲目重试。

## 5. 异步、并发与取消

- 不在持有标准库 Mutex/RwLock Guard 时 `.await`。
- 所有 `tokio::spawn` 必须有明确任务所有者、完成观测和取消路径。
- HTTP、模型、数据库和外部工具调用必须有超时。
- CancellationToken 传播到 Agent、Worker 和网络请求。
- 状态变更先持久化意图，再执行副作用；完成后记录结果。
- 不使用“先查再插”替代数据库唯一约束和事务。
- 对副作用设计幂等键；不能承诺分布式 exactly-once。

## 6. 数据库

- Migration 只追加，已发布 Migration 不原地修改。
- 所有租户表包含 organization_id，并有适配查询的索引。
- 所有按 ID 的查询同时包含 organization_id。
- 唯一约束表达业务幂等，例如 command_id、fingerprint 和外部集成资源。
- 多实体写入必须在一个事务中完成。
- 状态更新包含预期状态或 Revision，避免晚到 Worker 覆盖新状态。
- JSONB 可用于扩展证据，但核心查询字段必须结构化并建立约束。
- 不用应用层检查代替外键、有效期和必要非空约束。

## 7. Agent 与工具

- 工具 ID、参数和结果使用稳定 Schema。
- 每个工具声明 kind、access、trust 和 risk。
- 未知工具默认拒绝；未知 Scope 动作同样拒绝。
- 工具 Handler 在执行时重新做权限校验，不能只信任模型参数。
- 工具结果设置字节/行数上限，并保留 truncated 标记。
- 源码、日志和网页放入不可信数据上下文，不与系统指令混淆。
- 禁止通用 `exec_shell` 成为默认安全工具。
- 新主动工具必须同时提供策略测试、取消测试和靶场验证。

## 8. 文件与网络

- 外部路径先解析，再做根目录包含校验；防止绝对路径、`..` 和 Symlink 逃逸。
- 文件读取设置大小限制，二进制和图片走独立类型路径。
- URL 使用 URL Parser，不通过字符串拆分判断安全。
- 主机校验覆盖 Redirect 和 DNS 结果。
- 不接受模型提供的任意 Header、代理或 TLS 关闭选项。

## 9. Secret、日志与观测

- Secret 使用专用包装类型，Debug/Serialize 默认脱敏。
- Provider Snapshot、AuditEvent、错误和 traces 不保存 Secret。
- 日志包含 organization、scan、attempt 等结构化 ID，但不记录源码和凭证正文。
- Tracing Span 不跨越无法说明所有者的后台生命周期。
- 模型 Token、耗时、取消和工具失败纳入指标。
- 指标 Label 不使用用户输入、URL 全路径等高基数字段。

## 10. API 与序列化

- 遵循 [API 规范](api-design.md)。
- 请求 DTO 与领域类型分离，在边界校验。
- JSON 字段 camelCase，枚举 snake_case，时间 RFC 3339 UTC。
- 默认拒绝或明确处理未知关键字段，避免静默丢失安全设置。
- 列表统一 Cursor 分页，不允许无限制返回。
- 写接口支持 Idempotency-Key；更新接口使用 Revision/ETag。

## 11. 前端约定（开始 Web 实现时生效）

- TypeScript strict，禁止无说明的 any。
- API 类型从契约生成或共享单一 Source of Truth。
- 不在浏览器持久化高权限长期 Token。
- Finding 证据默认转义和脱敏，不使用未消毒 HTML。
- 所有异步视图有 loading、empty、error、cancelled 状态。
- 高风险操作展示目标、动作和影响，不能只有一个“确定”。

## 12. 测试与提交前检查

新增逻辑至少带与其风险相称的测试。安全、恢复、指纹和解析模块优先表驱动与性质测试。

代码阶段统一执行：

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

另需按变更运行 PostgreSQL 集成测试、OIDC 集成测试、真实模型评测或 Worker 靶场测试，并在交付说明中区分实际运行与未运行项。

## 13. 禁止事项

- 为通过测试而删除权限断言或缩小异常覆盖。
- 在注释中保留失效流程或旧协议作为第二份事实。
- 无证明地写入“安全”“零误报”“完全隔离”“exactly once”。
- 复制 danmo-work 的产品服务作为临时捷径。
- 在未经 ADR 的情况下引入新的核心基础设施。
