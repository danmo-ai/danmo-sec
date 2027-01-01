# ADR 0013：GitHub 集成采用固定 Commit 的源码快照

状态：Accepted  
日期：2027-01-01

## 背景

被动审查需要可恢复、可核对的源码版本。直接 `git clone` 会引入本机 Git 配置、hooks、LFS 和 submodule 等额外边界；当前环境还出现 `github.com` Git 入口超时，而 API 与 codeload 可用。

## 决策

- 首个 Provider 选择 GitHub，输入只允许规范 `owner/repository`，由 Owner 显式导入。
- 使用 GitHub API 解析默认分支和完整 Commit，再从 codeload 获取该 Commit 的 tar.gz。
- 不伪造本地 Git HEAD。Repository 保存 `provider=github`、`externalId`、`defaultBranch`、`sourceRevision` 和 `contentHash`。
- 对归档实施固定 Endpoint、禁重定向、超时、压缩/解包/文件数预算和严格路径/文件类型校验。
- 扫描与恢复均重新验证内容 Hash；本地仓库继续沿用 Git HEAD + clean worktree。
- 首版不包含 Token、私有仓库、Webhook、自动刷新或写回 GitHub。

## 理由

不可变快照与只读审查的需求一致，减少 Git 执行面和历史数据。显式内容 Hash 能防止导入后本地内容被替换而仍冒充原远程 Commit。

## 后果

无法依赖提交历史、子模块或 Git LFS 内容；大型仓库受当前预算限制。新 Commit 需要新导入，多实例之间也不会自动共享本地快照。公网匿名 API 有 Rate Limit，生产可用性需要后续显式凭证和调度设计。

## 替代方案

- 完整/浅 Git clone：保留更多 Git 语义，但扩大本机配置与协议攻击面，并受当前 Git 入口网络限制。
- 直接扫描分支最新内容：无法保证创建、执行和恢复使用同一代码。
- 在内存中直接送给模型：缺少可恢复、可复核的受控 Workspace。

## 验证方式

本地 HTTP 协议测试、RBAC/路径负向测试、真实 PostgreSQL/Scan/篡改 Smoke；公网匿名 Rate Limit 单独记录，不与本地通过混淆。详见 [GitHub 集成](../github-integration.md)。

## 相关文档

- [数据模型](../architecture/data-model.md)
- [威胁模型](../security/threat-model.md)
- [实现状态](../implementation-status.md)