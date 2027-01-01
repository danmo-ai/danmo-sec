# OpenTelemetry 运行观测

状态：Verified（控制面与本地 OTLP Collector；生产监控后端未验收）

## 启用与配置

默认不导出遥测，不设置 Endpoint 时没有外部遥测网络请求。只有显式配置才启用：

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `SEC_OTEL_EXPORTER_OTLP_ENDPOINT` | 未设置 | OTLP Collector 基础地址；程序分别追加 `/v1/traces` 和 `/v1/metrics` |
| `OTEL_METRIC_EXPORT_INTERVAL` | `60000` | 标准 SDK 指标导出间隔，单位毫秒；Smoke 使用 `1000` |
| `RUST_LOG` | `danmo_sec=info,tower_http=info` | 本地日志过滤，不决定是否导出 OTel |

非 Loopback Endpoint 必须使用 HTTPS；HTTP 只允许 `localhost` 或 Loopback IP。Endpoint 不允许内嵌用户名或密码。当前未实现自定义认证 Header、mTLS 和私有 CA 配置。

```bash
SEC_OTEL_EXPORTER_OTLP_ENDPOINT=https://otel.example.internal \
OTEL_METRIC_EXPORT_INTERVAL=60000 \
danmo-sec-control
```

## 信号与基数

Trace：

- `http.request`：HTTP method 和不带 query 的请求 path。
- `scan.execute`：一次扫描执行，包含 `scan_id`；异步执行不伪装成创建请求的同步子操作。
- `scan.recover`：启动或定期租约恢复。
- `intelligence.sync`：单个固定来源的同步执行。

Metric：

- `danmo_sec.scan.started`：新接受 Scan/Retest 的计数。
- `danmo_sec.scan.finished`、`danmo_sec.scan.duration_ms`：每次执行尝试的结果和耗时，含恢复执行；属性只有固定 `status`。
- `danmo_sec.intelligence.sync.finished`、`danmo_sec.intelligence.sync.duration_ms`：同步结果和耗时；属性只有固定 `source` 与 `status`。

组织 ID、仓库 URL、请求 query、凭证和 Finding 内容不会成为指标属性。Trace 不记录请求体、Authorization、模型凭证、源码或证据正文。扫描计数是执行观测，不应直接当作唯一业务 Scan 数。

## 导出与故障语义

Trace 使用批量导出，Metric 使用周期导出；正常退出时执行 flush 和 shutdown。SIGKILL、机器断电或 Collector 长期不可用可能丢失缓冲数据，导出失败不改变授权、扫描或情报事务结果。遥测不是审计日志的替代品，事务审计仍以 PostgreSQL 为准。

## 验证与边界

- Rust 测试启动真实本地 HTTP OTLP Server，解码 `ExportTraceServiceRequest` 和 `ExportMetricsServiceRequest`，检查 span 名称、扫描计数与耗时指标。
- 完整 Smoke 在真实控制面、双实例接管、数据库中断恢复和五类情报同步期间接收 HTTP binary 导出，确认 traces/metrics 两条路径及上述控制面信号。
- 尚未覆盖 danmo-agent 内部步骤、模型请求、远程 Worker、日志信号、Collector 认证、生产后端持久化、Dashboard、Alert 和 SLO。