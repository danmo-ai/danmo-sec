# 漏洞情报与依赖 Exposure

状态：Verified（限定范围；生产长期调度和全量公网导入仍需运行验收）

## 模型边界

- `Advisory`：CVE List、OSV、GitHub、NVD 等外部行业漏洞记录。
- `ExploitationSignal`：CISA KEV、EPSS 等独立风险信号，不与 CVSS 混为一个分数。
- `DependencySnapshot`：某个项目、仓库 Revision 和 lockfile 的依赖事实。
- `Exposure`：当前依赖与 Advisory 包范围匹配的结果，不是代码确认 Finding。
- `Finding`：现有代码审查或授权验证产生的安全结论，继续保留源码证据契约。

新 Advisory 入库后会对每个项目最新依赖快照重匹配。新快照会打开、保留或解除对应 Exposure。无法解析的版本范围计为 `unknownMatches`，不会静默当作安全或漏洞。

## 来源与同步

| Source | Full | Incremental / 按需 | 当前验证 |
|--------|------|--------------------|----------|
| OSV | `all.zip`，限制压缩包和单记录大小 | `modified_id.csv` + 变化 JSON；支持 `SEC_OSV_IDS` 指定记录 | 本地全量/增量 + 公网指定 CVE |
| CVE List V5 | 固定 Git 仓库全量解析 | Git diff + 新 commit 解析 | 本地 Git 全量/增量；未执行公网全库克隆 |
| CISA KEV | 完整 JSON | 每次全量快照并停用本次未见信号 | 本地 + 公网 1,882 条 |
| NVD | API 分页 | `lastModStartDate/lastModEndDate`；支持 `SEC_NVD_CVE_ID` | 本地 + 公网指定 CVE |
| EPSS | 每日 gzip CSV | 每次全量快照，批量 staged upsert | 本地 + 公网 436,592 条，约 77 秒 |
| GitHub Advisory | GraphQL 全量分页 | `updatedSince` + cursor | 本地协议测试；未做真实 Token 公网验收 |

同步按批次事务提交并续租。游标仅在最后一批成功后推进；同步运行、来源状态、原始 JSON、Payload Hash、来源修改时间、License 和错误均持久化。来源级 owner、fencing token 和过期时间防止多实例重复写入及旧任务晚到写入。

## 依赖覆盖

递归读取 `Cargo.lock`、`package-lock.json`、`poetry.lock` 和 `uv.lock`，不跟随 Symlink，跳过 `.git`、`node_modules`、`target` 和 `.venv`。当前匹配使用 SemVer、PEP 440 和 GitHub comparator；不支持的生态或非法版本返回 Unknown。

NVD 的 CPE 和 CVE List 的 vendor/product 不会直接映射为包级 Exposure。包匹配主要来自 OSV/GitHub Advisory。GitHub 单条 Advisory 若超过 100 个包范围会明确失败，不会静默截断。

## 配置

自动同步默认关闭。手动同步使用 Owner 或 Security Operator 角色：

```bash
danmo-sec intelligence sync --source osv
danmo-sec intelligence sync --source cisa_kev --mode full
danmo-sec advisory get --advisory CVE-2021-44228
danmo-sec inventory refresh --project PROJECT_ID
danmo-sec exposure list --project PROJECT_ID
```

可选环境变量：

- `SEC_INTEL_AUTO_SYNC=true`
- `SEC_INTEL_SOURCES=osv,cve_list,cisa_kev,nvd,epss`（GitHub 需显式加入）
- `SEC_INTEL_SYNC_INTERVAL_SECONDS=900`
- `SEC_INTEL_LEASE_SECONDS=120`
- `SEC_INTEL_BATCH_SIZE=200`（EPSS 公网验收使用 2000）
- `SEC_OSV_IDS=CVE-...`：只同步指定 OSV 记录，不推进全量游标。
- `SEC_NVD_API_KEY`、`SEC_GITHUB_TOKEN`：仅 Danmo Sec 显式配置，不读取 Work Secret Store。
- `SEC_NVD_CVE_ID=CVE-...`：指定 CVE 的 NVD 按需同步。
- `SEC_CVE_ALLOW_LOCAL=true` 与 `SEC_CVE_REPOSITORY=file:///...`：显式本地/离线 Git 镜像。
- `SEC_OSV_BASE_URL`、`SEC_OSV_API_URL`、`SEC_KEV_URL`、`SEC_NVD_URL`、`SEC_EPSS_URL`、`SEC_GITHUB_URL`：企业镜像覆盖。

HTTP 连接器限制 HTTPS 和来源域名，校验 DNS 结果并固定到已验证地址，逐个处理 Redirect，限制响应与解压大小。CVE Git 禁止 HTTP Redirect，并在执行前校验固定仓库地址。生产环境仍建议通过企业出口代理与镜像运行，不把当前实现描述为完整网络隔离 Worker。

## API 与界面

- `GET /v1/intelligence/sources`
- `POST /v1/intelligence/sources/{source}/sync?mode=incremental|full`
- `GET /v1/advisories`、`GET /v1/advisories/{id}`
- `POST /v1/projects/{id}/inventory`
- `GET /v1/projects/{id}/exposures`

Web“漏洞情报”页展示来源新鲜度、同步、Advisory 详情、项目快照和 Exposure。MCP 提供同名结构化能力。完整字段见 `contracts/m0-openapi.yaml`。

## 验证命令与证据

```bash
cargo test -p danmo-sec-intelligence
scripts/test_postgres_podman.sh
python3 scripts/smoke_m0.py
python3 scripts/smoke_intelligence_live.py  # 显式公网验收，不进入默认 CI
```

公网报告：`out/intelligence-live.json`。2026-12-31 对 CVE-2021-44228 验证了 OSV、NVD、KEV、EPSS 的真实归并，KEV/EPSS 数量如上。公网结果只代表当时来源状态，不是持续可用性 SLA。

尚未验证长期自动调度、超大规模全量 OSV/NVD 导入、真实 GitHub Token、生产出口代理和数据库容量保留策略。