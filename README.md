# Danmo Sec

Danmo Sec 是一个独立的企业级 Agentic AppSec 产品，计划直接内嵌 sibling `danmo-agent`，不依赖 `danmo-work/server-rust`。

当前处于 **M0-A 纵向闭环验证阶段**：Domain、Policy、Finding、PostgreSQL Store、只读 danmo-agent Runner、Scan 编排、OIDC/RBAC、事务审计、REST 和 CLI 已实现，48 个 Rust 测试通过；CLI→API→PostgreSQL→EmbeddedAgent→SARIF Smoke 已通过，支持版本化 Skill 驱动审查、游标分页、事务审计、可重放 SSE、JWKS 轮换刷新、PostgreSQL Scan Fencing 和经真实 SIGKILL 验证的授权过滤恢复。尚未进行真实模型评测；dq-ui Web 控制台已实现并通过构建、14 个前端测试和同源 Smoke，桌面/移动 Playwright、基础键盘路径及七页 axe WCAG 自动检查已通过。

## 产品方向

面向企业应用安全团队，形成以下闭环：

1. 代码与攻击面分析。
2. 在明确授权和隔离环境中验证漏洞。
3. 生成可审计 Finding 与证据。
4. 创建修复 PR、复测并保留完整状态历史。

首阶段聚焦 Web、API 和代码安全，不同时建设 SOC、EDR 或通用红队平台。

## 当前实现

- `danmo-sec-domain`：项目、仓库、Engagement、Scope、Scan 状态机和 Finding 契约。
- `danmo-sec-policy`：Scope Receipt、过期/撤销、生产限制、动作/目标与预算校验。
- `danmo-sec-findings`：Finding 指纹、幂等合并、Occurrence 和 SARIF 2.1.0。
- `danmo-sec-control`：PostgreSQL Migration、事务、租户组合外键、Scan CAS 和 Finding 持久化。
- `danmo-sec-agent`：EmbeddedAgent、只读 Workspace、只读工具和结构化审查结果。
- `danmo-sec-intelligence`：行业 Advisory、来源记录、利用信号、依赖解析和版本范围匹配。
- Scan Orchestrator：幂等创建、真实 Git HEAD、干净工作区、Finding 入库及取消竞态处理。
- GitHub 集成：Owner 导入固定 Commit 的 codeload 源码快照，内容 Hash、事务审计及扫描/恢复一致性校验。
- Vue 3 + dq-ui Web 控制台：项目、Engagement、Scan、Finding、漏洞情报、Exposure、SARIF 和 Audit。
- 漏洞情报：OSV/CVE List/KEV/NVD/EPSS/GitHub 同步、来源游标、Advisory 别名与利用信号。
- 依赖 Exposure：Cargo/npm/PyPI lockfile、版本范围匹配、修复解除和租户审计。
- 修复复测：Finding Revision 分诊、Work/PR 修复引用、独立 Retest 和证据化解决。
- 运行可靠性：数据库 `/readyz`、OTLP Trace/Metric、Ed25519 签名备份、调度保留及真实 Podman 恢复验证。
- Danmo Work Native 薄插件 + `danmo-sec-mcp` stdio 桥接；真实 Work 进程专家委派和一次权限审批通过。
- GitHub Actions：Rust、Web、文档链接和 PostgreSQL Service 集成测试。

详见 [实现状态与验证证据](docs/implementation-status.md) 和 [M0 运行指南](docs/m0-guide.md)。

## 本地检查

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 scripts/check_docs.py
scripts/test_postgres_podman.sh
python3 scripts/smoke_m0.py
```

## 文档入口

从 [docs/README.md](docs/README.md) 开始。核心阅读顺序：

1. [产品边界与阶段](docs/product/scope.md)
2. [系统总体架构](docs/architecture/overview.md)
3. [danmo-agent 嵌入设计](docs/architecture/agent-runtime.md)
4. [安全威胁模型](docs/security/threat-model.md)
5. [编码规范](docs/engineering/coding-standards.md)
6. [实施路线](docs/roadmap.md)

## 当前决策

- 独立项目，内嵌而不是 fork danmo-agent。
- 模型负责认知与局部编排，授权和策略由确定性代码负责。
- 领域扫描状态机是业务事实来源，Agent Checkpoint 只恢复推理。
- 第一阶段仅做被动代码审查，不向 Agent 开放通用 Shell。
- 企业多租户、授权、审计和证据等级从第一版领域模型开始设计。

## 参与设计

新增或修改重要设计前，先读 [贡献指南](CONTRIBUTING.md) 和 [ADR 规范](docs/decisions/README.md)。跨模块方案使用 [设计模板](docs/templates/design.md)，重大且难以逆转的决策使用 [ADR 模板](docs/templates/adr.md)。
