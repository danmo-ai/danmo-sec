# 部署与配置设计

状态：Proposed（运行配置、Scan 多实例 Fencing、Readiness、控制面 OTel、签名备份/调度和真实恢复已验证；生产部署未验收）

## 部署形态

### 本地开发

单控制面进程、本地 PostgreSQL、本地只读仓库和显式 Development Auth。仅绑定 Loopback，不用于客户或多租户演示。

### 企业自托管

控制面通过 PostgreSQL Scan 租约和 fencing token 支持多实例互斥与过期接管；PostgreSQL 与对象存储仍使用企业已有高可用能力。代码和主动验证 Worker 可部署在客户网络内，减少源码和流量外发。该能力不等于远程 Worker 隔离或生产 HA 已验收。

### 离线环境

需要预先打包模型访问方案、工具镜像、规则包和依赖。若无法访问外部模型，则必须配置企业模型网关或本地模型；不能承诺所有模型都具备相同安全审查效果。

## 配置分组

未来配置按以下类别管理：

- Server：监听地址、外部 URL、请求限制。
- Database/Object Store：连接和 Secret Reference。
- Identity：OIDC Issuer、Audience、Claim 映射。
- Repository：允许根目录、Git Integration。
- Models：租户准入、Endpoint、Secret Reference、预算。
- Worker：后端、镜像、资源和网络策略。
- Retention：日志、证据、报告和审计保留。

安全默认值：

- 不启用 Development Auth。
- 不开放主动网络。
- 不允许生产利用。
- 不信任任意仓库路径。
- 不记录 Secret 或完整敏感证据。
- 不因缺少可选策略而 fail open。

## 运维能力

- /healthz 表示进程存活，/readyz 表示关键依赖就绪。
- OpenTelemetry 已覆盖控制面 API、Scan 执行/恢复和情报同步，配置及边界见 [运行观测](telemetry.md)；Agent、Worker 和模型内部尚未接入。
- 备份必须同时考虑 PostgreSQL、对象存储和 danmo-agent RunStore 的一致性语义。
- 升级先执行 Migration 兼容性检查，支持控制面滚动升级。
- 提供组织级和全局紧急停止主动任务的能力。

## PostgreSQL 测试环境

本地可使用 `scripts/test_postgres_podman.sh`：脚本通过 Podman 启动隔离 PostgreSQL 16、选择随机 Loopback 端口、等待就绪、运行真实 Store 集成测试，并在退出时删除容器。镜像默认使用 `docker.m.daocloud.io/library/postgres:16-alpine`，可通过 `SEC_TEST_POSTGRES_IMAGE` 覆盖。CI 使用等价 PostgreSQL Service。

## Web 控制台

开发环境使用 Vite Loopback 代理到 `127.0.0.1:7901`。生产构建为 `web/dist`，启动 Server 时设置 `SEC_WEB_DIST=/absolute/path/to/web/dist` 即可同源托管 SPA；API 与静态页面共享 Origin，不额外开放 CORS。

## Readiness、备份与恢复（已验证）

完整的 OpenSSH Ed25519 签名、调度和保留说明见 [签名备份与恢复](backup.md)。

- `GET /healthz`：仅表示进程存活，不用于流量就绪。
- `GET /readyz`：实际执行 PostgreSQL `SELECT 1`，失败返回 503；不需要认证，不包含连接信息。
- `backup --signing-key`：生成 PostgreSQL custom dump、各实例 Agent SQLite、SHA-256 manifest 和 OpenSSH Ed25519 签名。
- `check --public-key`：恢复前验证签名和所有文件；`schedule` 提供串行周期备份与最新 N 份保留。
- `verify --public-key`：验签后恢复到新的 Podman PostgreSQL，启动真实 Server，并检查 Ready 和真实业务数据。

示例（容器内本地可信连接适用于测试环境）：

```bash
python3 scripts/backup_restore.py backup \
  --container danmo-sec-postgres \
  --database danmo_sec --user danmo_sec \
  --output /secure-backups/2026-12-31 \
  --data-store control-a=/var/lib/danmo-sec/control-a \
  --data-store control-b=/var/lib/danmo-sec/control-b \
  --signing-key /secure-keys/danmo-sec-backup
```

远端 PostgreSQL 也可不提供 `--container`，由 `DATABASE_URL` 和本机 `pg_dump` 执行；脚本拆分连接参数并通过 `PGPASSWORD` 环境传递密码，不把 URL 或密码打印到日志。输出目录应为受限权限，备份包含源码/运行信息，仍需企业加密存储和访问控制。生产恢复必须提供 `--public-key`；无公钥的未签名恢复只用于兼容早期备份。签名不替代加密。

多实例部署应备份各实例独立 `SEC_DATA_DIR`，恢复时选择与目标实例对应的 Agent store。源代码仓库和 CVE Git 缓存不属于该备份；仓库必须另行可用，外部情报缓存可以重新同步。对象存储尚未引入，不存在另一份对象备份流程。

完整 Smoke 已执行签名、篡改拒绝、两轮调度保留、真实 restore→ready→业务读取校验，以及本地 OTLP traces/metrics 导出。备份加密/异地存储、生产遥测后端和生产灾难恢复演练仍未实现或未验收。
## Open questions

- 商业首发以单个企业自托管还是多租户 SaaS 为主。
- 审计和证据保留期的产品默认值及客户可配置范围。
- 离线规则包和工具镜像的签名、更新与回滚机制。
