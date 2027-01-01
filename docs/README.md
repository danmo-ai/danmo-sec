# Danmo Sec 文档地图

## 阅读与职责

| 分类 | 文档 | 回答的问题 |
|------|------|------------|
| 产品 | [范围与阶段](product/scope.md) | 做什么、不做什么、何时做 |
| 架构 | [总体架构](architecture/overview.md) | 系统分层和依赖边界 |
| 架构 | [Agent 运行时](architecture/agent-runtime.md) | 如何内嵌 danmo-agent |
| 架构 | [控制面与执行面](architecture/control-and-execution.md) | 扫描如何调度、隔离和恢复 |
| 架构 | [领域数据模型](architecture/data-model.md) | 业务事实及状态归属 |
| 架构 | [核心工作流](architecture/workflows.md) | 从授权到复测如何闭环 |
| 安全 | [威胁模型](security/threat-model.md) | 防谁、防什么、边界在哪里 |
| 安全 | [授权与策略](security/policy-and-authorization.md) | 谁在什么范围内能做什么 |
| 工程 | [编码规范](engineering/coding-standards.md) | 代码如何组织和验证 |
| 工程 | [API 规范](engineering/api-design.md) | 对外契约如何保持一致 |
| 工程 | [测试与评测](engineering/testing-and-evaluation.md) | 如何证明功能和安全有效 |
| 运维 | [部署与配置](operations/deployment.md) | 部署形态和运维边界 |
| 运维 | [OpenTelemetry](operations/telemetry.md) | 如何启用、验证并限制运行遥测 |
| 运维 | [签名备份与恢复](operations/backup.md) | 如何签名、调度、保留并验证恢复 |
| 评测 | [安全与质量评测](evaluation/strategy.md) | 如何衡量真实产品效果 |
| 实模 | [真实模型评测](evaluation/real-model.md) | 如何显式运行本地 fixture 评测 |
| 情报 | [漏洞情报与 Exposure](intelligence.md) | 行业漏洞如何更新并匹配项目依赖 |
| 集成 | [GitHub 源码快照](github-integration.md) | 如何导入固定 Commit 并保持扫描内容一致 |
| 工作流 | [Finding 分诊与复测](finding-workflows.md) | 如何记录修复和证据化解决 |
| 决策 | [ADR 索引](decisions/README.md) | 为什么采用当前方案 |
| 路线 | [实施路线](roadmap.md) | 下一批可交付任务是什么 |
| 进展 | [实现状态与证据](implementation-status.md) | 哪些能力已经实现并由什么验证 |
| 使用 | [M0 运行指南](m0-guide.md) | 如何运行 Server、CLI 和 Smoke |
| 控制台 | [Web 控制台](web-console.md) | dq-ui 页面、身份、开发和验证边界 |
| Native | [Danmo Work 集成](native-integration.md) | MCP 工具、凭证与跨端协作 |

## 文档维护规则

1. 总体架构只保留稳定结构，详细规则进入对应专题。
2. ADR 记录决策及替代方案，日常实现细节直接更新原设计文档。
3. 已实现行为改变时更新专题文档，不追加相互矛盾的新段落。
4. 待决问题使用 `Open question`，并写清阻塞的决策或实现。
5. 新模块必须能从本索引到达；失效相对链接视为文档测试失败。
6. 所有示例使用虚构租户、靶场和凭证。
