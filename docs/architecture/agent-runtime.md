# danmo-agent 嵌入设计

状态：Accepted（M0 Runner、策略过滤恢复及 Mock 工具循环已验证；真实 SIGKILL 联合恢复和真实模型待验证）

## 复用边界

直接依赖 sibling `danmo-agent` 的发布版本或 path crate：

- EmbeddedAgent、SubmitRun、RunResult。
- Agent Loop、工具注册、审批与取消。
- Skill、MCP、子 Agent 和模型协议适配。
- SQLite RunStore、Event Journal、Compaction 和 Checkpoint。

Danmo Sec 不复制 Agent Loop，不修改模型消息来承载业务状态，也不把 Engagement/Finding 放入通用 Table Store。

## 宿主职责

### Provider Factory

- 根据租户允许的配置解析模型。
- 凭证仅在调用时从 Secret Resolver 获取。
- Provider Snapshot 不包含明文凭证。
- 记录模型、参数和配置版本，支持审计与复现。

### Workspace Resolver

- 将项目映射到经过 canonicalize 的仓库根目录。
- 拒绝绝对路径、ParentDir、可变请求和逃逸根目录的 Symlink。
- M0 只注册 read_file、grep、glob。
- 不因路径只读就默认可读取宿主机任意目录。

### Tool Catalog

- 工具使用明确 JSON Schema 和 ToolClassification。
- Agent 只能获得当前角色和 Engagement 授予的工具。
- M0 不注册 Shell、网络、写入、MCP 和通用 HTTP。
- 工具结果在写入上下文前限制大小，并视为不可信数据。

## Agent 角色

M0 只有一个 Security Coordinator/Code Analyst 执行路径，避免未经验证的多 Agent 复杂度。

M1 评测后再拆分：

- Coordinator：拆解和汇总，不持主动工具。
- Code Analyst：只读代码分析。
- Validation Agent：只持有当前 Scope 允许的验证工具。
- Remediation Agent：只写隔离分支。

## 当前驱动形态

一个 Scan 对应一个 Agent Run 和一个主 Turn，Turn 内允许多个 LLM/Tool Step。System Prompt 只保留安全边界与输出契约；版本化 `security-review` Skill 通过 `read_skill` 按需读取；Goal 不承载隐藏阶段。Skill 版本和 Hash 同时写入 ScanRun 与 Provider Snapshot。详见 ADR 0007。

## 输出契约

模型输出只是候选 ReviewOutcome：

- summary
- candidate findings
- open questions
- limitations

只有满足字段、路径、证据、严重度和置信度校验的候选才能进入 Finding 流程。M0 所有正式 Finding 最多是 `code_confirmed`；模型不能声明 `exploit_validated`。

低置信度候选进入 Open Questions，不自动变成 Finding。

## 状态与恢复

- `command_id` 使用领域 Scan 的幂等键。
- `external_session_id` 对应安全扫描会话，不复用普通聊天 Session。
- ScanRun 与 AgentRun 分开保存 ID 和状态。
- 控制面启动恢复先处理领域任务租约，再恢复可恢复的 Agent Run。
- 恢复前重新检查 Engagement 有效期、Scope Hash 和取消状态。
- 工具副作用未来必须具有领域幂等记录；Checkpoint 不代表副作用 exactly-once。

## 取消与超时

取消 Scan 时需要同时：

1. 将领域 Scan 标记为 cancelling/cancelled。
2. 取消 EmbeddedAgent Run。
3. 取消 Worker、浏览器和外部请求。
4. 关闭未完成工具调用并记录审计。
5. 保留已有证据，但不生成完整结论。

## Open questions

- 是否将通用 Model Catalog/Secret Resolver 抽为独立共享 crate；在抽离前先实现 Danmo Sec 自有窄接口。
- 结构化输出采用 Provider Schema 还是严格 JSON 校验重试，需要按支持模型做兼容评测。
