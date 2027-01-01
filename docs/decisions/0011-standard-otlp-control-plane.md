# ADR 0011：默认关闭的标准 OTLP 控制面观测

状态：Accepted  
日期：2026-12-31

## 背景

扫描跨 API、异步执行、情报同步和故障恢复，单靠文本日志难以关联耗时与结果；但遥测可能带出敏感信息，也不能因 Collector 故障影响安全事务。

## 决策

- 使用 OpenTelemetry Rust SDK 和 OTLP HTTP binary，标准路径为 `/v1/traces` 与 `/v1/metrics`。
- 仅显式设置 `SEC_OTEL_EXPORTER_OTLP_ENDPOINT` 时启用；非 Loopback 强制 HTTPS，不接受 URL 内嵌凭证。
- 第一阶段覆盖 HTTP、Scan 执行/恢复和情报同步；指标属性仅使用固定状态和来源，禁止租户、Scan ID、URL query 或 Secret 成为指标标签。
- Trace/Metric 失败不改变业务结果；PostgreSQL 事务审计仍是授权与操作事实来源，OTel 不替代审计。
- 正常退出 flush；不承诺 SIGKILL 后缓冲数据仍完整。

## 理由

标准协议可复用企业现有 Collector 和后端，默认关闭及固定标签降低数据外发与高基数风险。先观测控制面可验证最关键的长期任务与恢复路径，而不宣称尚未接入的 Agent、模型和远程 Worker 已被覆盖。

## 后果

部署方需要自行提供 Collector、TLS、后端存储和告警。当前没有认证 Header/mTLS 配置、日志信号、生产 Dashboard 或 SLO；缓冲遥测可能因进程崩溃丢失。

## 替代方案

- 仅使用文本日志：实现简单，但缺少标准化 Trace/Metric 聚合。
- 默认开启或导出详细业务属性：便于演示，却增加意外外发、Secret 泄漏和高基数风险。
- 自研监控协议：增加客户端和企业接入成本，没有互操作优势。

## 验证方式

Rust 测试对真实 OTLP protobuf 请求解码并断言内容；完整 Smoke 验证 API、扫描、恢复和情报同步的实际导出。详见 [运行观测](../operations/telemetry.md)。

## 相关文档

- [部署与配置](../operations/deployment.md)
- [实现状态](../implementation-status.md)