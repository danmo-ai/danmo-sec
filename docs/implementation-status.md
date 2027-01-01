# 实现状态与验证证据

最近更新：2027-01-01

本页只记录可核对的事实。单元或 Mock Verified 不表示真实模型、HA 或企业生产环境已经验证。

## 当前批次：M0-A 持久化与只读 Agent 内核

| 模块 | 状态 | 已实现范围 | 验证证据 |
|------|------|------------|----------|
| Workspace / CI | Implemented | Rust 1.100.1、七 crate Workspace、fmt/clippy/test/docs/npm audit CI、PostgreSQL CI Service | 本地对应命令通过；GitHub 远端运行待验证 |
| Domain | Verified（单元级） | Project、Repository、Engagement、Scope、Scan 状态机、Finding 契约 | 6 个单元测试通过 |
| Policy | Verified（单元级） | Scope Receipt、动作/仓库/URL 校验、撤销/过期、生产主动动作拒绝、预算 | 5 个单元测试通过 |
| Findings | Verified（单元+真实数据库） | 稳定指纹、Occurrence、Revision、分诊、修复引用、Retest、证据解决和重开、SARIF | 5 个单元测试 + 1 个完整 PostgreSQL 生命周期测试 + 真实 CLI/REST 工作流 Smoke 通过；Web 提供分诊/修复/复测面板 |
| PostgreSQL Store | Verified（真实数据库） | Migration、组合外键、事务、租户查询、Scan CAS、单调 Fencing Token、Finding 事务合并 | 3 个 Podman PostgreSQL 16 集成测试通过，含并发认领唯一赢家及旧 Worker 状态/Finding 拒绝 |
| danmo-agent Runner | Verified（Mock Provider） | EmbeddedAgent、只读 Workspace、版本化 SkillProvider、结构化输出、取消映射 | 4 个测试通过，含 read_skill→read_file 真实 Loop |
| Scan Orchestrator | Verified（联合 Smoke） | 幂等创建、真实 Git HEAD、Queue→Agent→Finding→完成/失败/取消、跨层取消、心跳与过期接管 | 5 个编排测试及真实 PostgreSQL/EmbeddedAgent Smoke 通过 |
| OIDC / RBAC | Verified（REST 集成） | 签名/Issuer/Audience/Expiration/JWK 算法、组织/角色、未知 kid JWKS 刷新、跨租户与请求体租户覆盖拒绝 | 3 个认证测试 + 1 个 OIDC REST 负向测试通过 |
| REST / CLI | Verified（联合 Smoke） | 项目、Engagement、Scan、Finding、SARIF、幂等与 RBAC | REST 集成测试 + 真实 Server/CLI Smoke 通过 |
| Startup Recovery | Verified（真实双进程故障接管） | 非终态 Scan 重校验、白名单 Agent 恢复、同目录恢复、独立目录跨实例接管、避免重复 start | 恢复测试 + 同目录 SIGKILL Smoke + 双 Server 实例共享 PostgreSQL 的 SIGKILL 接管 Smoke；danmo-agent 50 通过、1 忽略 |
| Readiness / Backup / Restore | Verified（真实中断、签名与恢复） | `/healthz`/`/readyz`、PG custom dump、Agent SQLite、SHA-256、OpenSSH Ed25519 签名、调度/保留、新实例业务校验 | REST/PG + 7 个备份安全测试 + PostgreSQL 中断恢复 + 签名/篡改/同秒调度/真实 Podman 恢复 Smoke |
| Cursor Pagination | Verified（真实数据库） | Projects/Findings/Audit 的 timestamp+ID 稳定倒序游标、limit 上限和 nextCursor | 游标单元测试 + PostgreSQL 多页/租户测试通过 |
| Transactional Audit | Verified（联合 Smoke） | 业务写入同事务追加事件、租户只读查询、角色控制、失败事务不留审计 | REST 断言、PostgreSQL 集成和 Smoke 通过 |
| Web Console | Verified（浏览器+基础可访问性） | Vue/dq-ui、六个业务页面、OIDC/开发登录、漏洞情报、sessionStorage、真实 API、静态托管 | 14 个前端测试、生产构建、桌面/移动流程、Tab/Enter 键盘路径通过；七页 axe WCAG A/AA 0 violations |
| Native Bridge | Verified（真实 Work 进程联合 Smoke） | stdio MCP、21 个结构化工具、Work 内置专家/Skill/插件、Advisory/Exposure/Remediation/Retest | MCP 测试、资源同步及真实 Work team→expert→审批→MCP 项目查询通过；egui UI/修复/生产 OIDC 待验收 |
| Scan SSE | Verified（联合 Smoke） | 持久事件序列、Last-Event-ID、终态关闭、CLI follow | REST 重放测试与 Smoke 通过 |
| GitHub Repository Import | Verified（本地协议+真实 PG/Scan） | Owner 导入、默认分支/Commit、codeload 快照、内容 Hash、路径/链接/预算限制、事务审计、扫描与恢复校验 | 3 个模块测试 + 1 个 REST 负向测试 + 完整 Smoke/篡改拒绝；公网匿名 API Rate Limit 403，尚未通过 |
| Vulnerability Intelligence | Verified（限定范围） | OSV/CVE List/KEV/NVD/EPSS/GitHub Connector、增量/全量、游标、来源租约、别名、原始证据 | 本地协议/PostgreSQL 通过；OSV/NVD/KEV/EPSS 公网通过；GitHub 实 Token 与公网 CVE 全库未验收 |
| Dependency Exposure | Verified（真实数据库） | Cargo/npm/PyPI lockfile、SemVer/PEP 440/comparator、双向重匹配、解除与租户隔离 | PostgreSQL 集成 + CLI/API/MCP/Web Smoke 通过；Unknown 显式保留 |
| OpenTelemetry | Verified（控制面+本地 Collector） | 默认关闭、OTLP HTTP binary、HTTP/Scan/恢复/情报 Trace、扫描与同步计数/耗时、固定低基数标签 | 2 个 OTel 测试（含真实 protobuf 解码）+ 完整 Smoke 导出通过；Agent/模型/Worker 和生产后端未覆盖 |
| Real-model Eval Harness | Implemented | 显式授权环境、两个授权/安全 fixture、结构化报告和失败口径 | 编译与 Clippy 通过；真实模型未运行 |

## 已验证命令

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 scripts/check_docs.py
python3 -m unittest discover -s scripts -p 'test_*.py'
scripts/test_postgres_podman.sh
npm --prefix web test -- --run
npm --prefix web run build
npm --prefix web audit
SEC_SMOKE_WEB_E2E=1 python3 scripts/smoke_m0.py
python3 scripts/smoke_work_native.py  # 需 sibling danmo-work；真实进程+Mock 模型
python3 scripts/smoke_intelligence_live.py  # 独立公网验收
```

结果：Rust 48 个测试、备份 Python 7 个测试、Web 14 个测试通过，0 失败；CLI→API→PostgreSQL→EmbeddedAgent→SARIF Smoke（含 GitHub 快照/SIGKILL/SSE/MCP/OTLP/签名备份与调度）及桌面/移动 Playwright、键盘路径和七页 axe 检查通过；漏洞情报公网验收通过；`npm audit` 为 0 漏洞；文档相对链接全部有效。PostgreSQL 测试通过 Podman 在随机 Loopback 端口运行，并在脚本结束时删除测试容器。Danmo Work server-rust 回归为 236 个测试通过、1 个忽略；真实 Work 专家委派 Smoke 连续两次通过。

## 已验证安全保证

纯领域和策略测试：

- 相对路径拒绝绝对路径和 ParentDir。
- 生产 Engagement 不允许主动动作。
- 撤销、过期、Scope 变化和预算耗尽会拒绝。
- 低置信度和假设不能成为正式 Finding。
- Finding 人工修改使用 Revision CAS；accepted_risk 需要 Owner、理由和未来到期时间。
- Retest 的 not_observed 不自动解决；Reviewer 提供回归证据后才 resolved，后续同 Fingerprint 会重开。
- Scan 与 Retest 同事务提交，重复 Idempotency-Key 不创建新 Scan。
- 错误签名、Issuer、Audience、过期 Token、未知角色、未知 kid 和 JWK 算法不一致均返回 401。
- 有效 Token 不能读取其他组织资源；请求 JSON 中的 organizationId 被未知字段校验拒绝。
- 情报同步游标只在持久化成功后推进；旧同步 token 不能写入。
- Advisory 与 Finding 分离；Exposure 只对最新依赖快照计算，可随修复解除。
- KEV 全量快照可停用本次未见的旧信号；EPSS 436,592 条真实记录通过批量 staged upsert 入库。

真实 PostgreSQL：

- 跨组织 Project、Engagement、Scan 和 Finding 访问被拒绝或为空。
- 组合外键阻止跨租户 Engagement。
- Scan 旧 Revision 更新返回 Conflict。
- 同一 Scan 重放不增加 Occurrence，新 Scan 合并到同一 Finding。
- 扫描命令按组织 + Idempotency-Key 去重，不同请求复用同一 Key 会冲突。
- 取消经过 Orchestrator CancellationToken 和 Runner 双通道传播，不依赖 AgentRun 已注册。
- 重启恢复先检查 Engagement、Scope 和 Git HEAD/快照内容 Hash；过期或内容变化时失败关闭，不进入允许恢复白名单。
- GitHub 导入仅 Owner 可用，归档路径、链接、大小和文件数受限；修改导入快照后不能创建 Scan。
- SIGKILL 后若旧执行租约仍存活，Runner 等待并在到期后 resume，不强制抢占。
- `/readyz` 实际探测 PostgreSQL，故障时返回 503；数据库重启后原 Scan 恢复完成。
- 签名备份恢复到新容器后，Project/Scan/Advisory/Exposure/Audit 和 resolved Finding 均可读取；篡改 manifest/payload、缺少公钥或签名均拒绝。
- 调度仅在成功后清理，严格跳过未知/未完成目录；同秒两轮 Smoke 保留最新完整备份。
- 多实例认领递增 fencing token；活租约防重，过期后接管。
- 两个真实控制面进程使用独立 Agent 数据目录和共享 PostgreSQL；主进程 SIGKILL 后，第二进程接管同一 Scan 并继续提供 MCP/Web/API。
- 旧 owner/token 或过期 Worker 无法更新 Scan 或合并 Finding；新 owner 可继续完成。

真实 danmo-agent Loop + Mock Provider：

- 模型通过 read_file 读取 fixture，并获得结构化 Finding。
- 实际下发工具只有 read_skill、read_file、grep、glob；Skill 版本和 Hash 同时进入 Scan 与 Provider Snapshot。
- Workspace 拒绝可变请求、路径逃逸和 Symlink 逃逸。
- 仓库内容在运行后保持不变，Provider Snapshot 不包含凭证字段。

尚未验证真实模型质量、远程多租户 Worker、DNS/Redirect 网络执行、数据库自身 HA 或生产滚动升级。真实 SIGKILL 恢复、持久 SSE 和 PostgreSQL Scan Fencing 已通过各自测试。联合 Smoke 使用确定性 Mock Provider，不能作为真实模型检出率证据。

## 下一批

1. 在显式提供测试模型和凭证后，运行小规模真实模型审查评测。
2. Work egui 桌面 UI 操作、跨端修复和生产 OIDC 注入验收（真实 Work 进程专家委派已通过）。
3. PostgreSQL 自身 HA 和滚动升级验收（双进程接管、数据库停止/重启恢复已验证）。
4. 情报长期自动调度、全量公网导入容量、真实 GitHub Token 和生产出口代理验收。
5. 按需补充人工视觉与完整无障碍评审。
