# API 设计规范

状态：Proposed（M0 路由、事务审计、游标分页、SSE、JWKS 刷新和 Scan Fencing 已验证）

## 基本约定

- 业务 API 使用 `/v1` 前缀；`/healthz` 只表示存活，`/readyz` 实际探测 PostgreSQL 并在失败时返回 503。
- JSON 使用 camelCase；枚举使用 snake_case。
- 时间使用 UTC RFC 3339。
- 资源 ID 不透明且带类型前缀。
- Organization 从认证 Token 派生，不接受正文覆盖。
- 所有请求有 Request ID，响应和审计可关联。

## 认证与授权

- 用户/API Client 使用 OIDC Bearer Token。
- Service Account 使用独立受众和短期凭证。
- 每个端点明确所需角色和 ABAC 条件。
- 跨租户资源统一返回防枚举响应。
- Development Auth 仅用于显式本地环境，不能出现在生产配置。

## 请求与幂等

- 创建 Scan、Approval、PR 等副作用操作要求 Idempotency-Key。
- 相同 Key + 相同请求返回原结果；相同 Key + 不同请求返回冲突。
- 更新使用 Revision 或 If-Match，晚到请求不能覆盖新状态。
- 扫描创建返回 202、Scan ID 和状态查询地址。
- 不用 200 + 长时间阻塞 HTTP 请求模拟异步任务。

## 错误格式

采用 RFC 9457 Problem Details 风格：

```json
{
  "type": "https://danmo.sec/problems/scope-expired",
  "title": "Engagement scope has expired",
  "status": 409,
  "detail": "Reauthorize the engagement before retrying.",
  "instance": "/v1/scans/scn_...",
  "code": "scope_expired",
  "requestId": "req_..."
}
```

Detail 不泄露 Secret、其他租户资源或内部堆栈。校验错误使用稳定字段路径。

## 列表与事件

- 使用 cursor + limit，默认和最大 limit 明确。
- 排序稳定，包含唯一 ID 作为最终排序键。
- SSE 只提供通知和实时事件，刷新后以持久 API 为准。
- 事件包含 eventId、eventType、occurredAt、resourceId、revision。
- 客户端断线重连用 Last-Event-ID；过期游标必须明确提示重新同步。

## M0 资源草案

- Projects / Repositories
- Engagements / Scans
- Findings / Occurrences
- Reports / Audit Events
- Model Usage

详细字段在对应模块实现前单独评审，不在规范中预先制造完整但无约束的 API。

## 报告与互操作

- SARIF 2.1.0 保留 rule、location、level、message 和 Finding 扩展属性。
- 导出是异步或有限大小同步请求，禁止无边界大响应。
- PDF/Markdown 是展示格式，不是业务事实来源。
- Webhook 使用签名、时间戳、重放保护和幂等投递记录。

## Open questions

- API 对外路径采用组织显式 Segment，还是完全从 Token 隐式确定；当前倾向隐式以减少混淆。
- 扫描事件的持久保留与 SSE 重放窗口。
