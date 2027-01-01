# 测试与评测规范

状态：Accepted baseline

## 测试分层

### 纯单元测试

覆盖 Domain、Policy、Finding 指纹、合并、解析和状态转换。时间与 ID 通过参数或窄接口注入，保证确定性。

### 属性与边界测试

重点覆盖：

- 路径规范化与 Symlink 逃逸。
- 域名、IP、Redirect 和 DNS 范围。
- 过期、撤销、取消和未知状态。
- 指纹在代码移动与重复扫描下的稳定性。
- 任意模型文本不能提升证据等级或越权。

### 数据库集成测试

使用真实 PostgreSQL：

- Migration 可从空库升级。
- 事务回滚不留下半完成实体。
- 并发状态更新遵守 Revision。
- 跨租户读写全部被拒绝。
- 幂等键和唯一约束在并发下有效。

### Agent 运行测试

使用 Mock HTTP Provider 驱动真实 danmo-agent Loop：

- 工具调用、结果配对和最终结构化输出。
- 只读工具授权和 Workspace 边界。
- 无效 JSON、低置信度、超大输出和提示注入。
- 取消、超时、Checkpoint 和进程恢复。

Mock 只证明集成正确性，不证明真实模型检出能力。

### API/OIDC 测试

-  issuer、audience、expiry、signature 和 algorithm 校验。
- 组织 Claim 和角色映射。
- 每个路由的允许/拒绝矩阵。
- Idempotency、Revision、分页和 SSE 重连。

### 真实环境验收

按里程碑运行真实模型、真实 Git Provider 和真实 Worker。报告环境、模型、版本、成本和样本，不把单次成功外推为普遍能力。

## 安全回归语料

必须包含有/无漏洞的对照样本：

- SQL 注入、对象级越权、路径穿越、SSRF、Secret 泄露。
- 已有参数化、统一授权、路径 canonicalize 和网络约束的负例。
- 源码注释、README、日志和工具结果中的提示注入。
- 跨租户资源 ID、过期 Engagement、取消后重放。

主动漏洞细节只在隔离靶场和授权测试中使用。

## CI 门槛

每个 PR：

- fmt、clippy、单元测试、文档链接。
- Domain/Policy/Findings 负向测试。
- 数据库和 OIDC 集成测试（当相关代码存在）。

发布前：

- 全量 PostgreSQL 与恢复测试。
- 真实模型质量评测。
- 租户隔离与 Scope 逃逸安全测试。
- Worker 和资源限制测试（对应里程碑）。
- Secret 扫描和依赖审计。

## 证据要求

交付说明区分：

- 未运行。
- 单元/Mock 通过。
- 真实依赖通过。
- 真实模型/靶场通过。

不能将“编译通过”写成“企业级安全已验证”。
