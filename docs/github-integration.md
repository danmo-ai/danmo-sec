# GitHub 源码快照集成

状态：Verified（本地协议、真实 PostgreSQL 与 Scan；公网匿名验收受 Rate Limit 阻塞）

## 使用

仅 Owner 可以导入，输入规范为 `owner/repository`，不接受到处填写的 URL、`.git` 后缀或路径片段：

```bash
danmo-sec github import \
  --repository octocat/Hello-World \
  --name hello-world-review
```

对应 API：`POST /v1/integrations/github/repositories`，正文为 `repository` 和可选 `projectName`。响应包含 Project、Repository、默认分支、`sourceRevision` 和 `contentHash`。导入记录写入 `github.repository.imported` 事务审计。

## 快照语义

1. 从 GitHub API 读取默认分支，再解析该分支的完整 Commit SHA。
2. 从 codeload 下载该 Commit 的 tar.gz，不使用分支浮动引用作为扫描版本。
3. 解压到 `SEC_REPOSITORY_ROOT/github/<project-id>/<repository>` 的项目隔离临时目录，完成后原子改名。
4. 对相对路径和文件内容计算确定性 SHA-256 `contentHash`。
5. Scan 使用远程 `sourceRevision`；创建和恢复时重新计算当前快照 Hash，内容变化、Symlink 或 `.git` 出现会失败关闭。
6. 数据库存储失败会删除未入库目录。GitHub 归档不生成伪造的本地 Git Commit。

首版只保留被动审查所需源码，不包含提交历史。当前没有自动刷新；需要新 Commit 时执行新的导入。

## 安全预算与配置

- 每个 HTTP 操作 60 秒超时，禁止重定向到未声明主机。
- 压缩包最大 50 MiB，解包内容最大 200 MiB，最多 10,000 个文件。
- 只接受常规文件和目录；拒绝绝对路径、ParentDir、反斜杠路径、`.git`、Symlink、Hardlink 和特殊文件。
- 远程返回、归档和源码均是不可信输入；Git 命令和归档内容不会成为 Agent 工具授权。
- 当前不读取或注入 GitHub Token，不支持私有仓库。

默认 Endpoint 固定为 `https://api.github.com` 与 `https://codeload.github.com`。`SEC_GITHUB_API_BASE_URL` / `SEC_GITHUB_ARCHIVE_BASE_URL` 仅用于协议测试；覆盖为 Loopback HTTP 时还必须显式设置 `SEC_GITHUB_ALLOW_LOCAL=true`。

## 验证证据与公网状态

- 3 个 GitHub 模块测试覆盖名称/分支、归档路径、本地 HTTP 协议、内容 Hash 和篡改拒绝。
- 1 个 REST 测试覆盖非 Owner 403 和非法名称 400。
- 完整 Smoke 使用本地 GitHub API/codeload fixture，在真实 PostgreSQL 中导入并扫描，验证远程 Revision、事务审计和修改后拒绝扫描。
- 2027-01-01 的独立公网验收确认 `api.github.com` 与 `codeload.github.com` 可访问，但匿名 API GET 返回共享 IP Rate Limit 403，配额重置为 01:34:37 UTC；因此不标记公网导入通过。记录为 `out/github-live.json`。

配额恢复后可显式重跑：

```bash
cargo test -p danmo-sec-control github::tests::imports_public_github_head \
  -- --ignored --nocapture
```

尚未实现私有仓库、GitHub Enterprise、Webhook、自动同步、PR 创建或 GitLab 集成。