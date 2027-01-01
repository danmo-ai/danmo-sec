# Finding 分诊、修复与复测

状态：Verified（PostgreSQL 生命周期；真实 CI/PR 执行未实现）

## 状态与责任

Finding 新增 `revision`、`assignee`、`resolutionNote`、`riskExpiresAt` 和 `updatedAt`。所有人工修改使用 Revision CAS，并写入事务审计。

- Owner / Security Operator / Reviewer 可以分诊、链接修复和发起 Retest。
- `accepted_risk` 只有 Owner 可以设置，必须有理由和未来到期时间。
- `false_positive` 必须有理由。
- 普通 triage 不允许直接写 `resolved`。
- 新 Occurrence 保留历史；已解决或风险已到期的 Finding 会重新打开。

## Remediation

`FindingRemediation` 支持 `work_session`、`branch`、`pull_request` 和 `commit`，保存外部引用、可选 HTTPS URL 和 ready/in_progress/merged 状态。链接有效修复工作会把 Finding 推进到 `fix_ready`，但当前不会自行创建分支、修改代码、创建 PR 或合并。

```bash
danmo-sec findings link --finding FINDING_ID \
  --kind work_session --reference WORK_SESSION_ID --status in_progress
```

Work 专家只通过 MCP 记录这些事实，不用 Shell 或通用 HTTP 绕过 API。

## Retest

Retest 是新的独立 Scan，不追加隐藏 Turn。它引用原 FindingOccurrence，使用当前 Engagement、当前 Git HEAD 和原 Fingerprint，并保留单独状态：

- `pending` / `running`
- `still_present`：仍观察到同一 Fingerprint，Finding 在同一事务重新打开。
- `not_observed`：本次静态审查没有再观察到，但这不是回归测试通过的证据。
- `failed` / `cancelled`
- `confirmed_resolved`：Reviewer 显式提供修复与回归/CI 证据后确认。

Scan 与 Retest 的状态写入在同一事务完成，并使用 Scan 的 lease/fencing。重复 Idempotency-Key 返回原 Retest，不创建第二个 Scan。

```bash
danmo-sec findings retest --finding FINDING_ID
danmo-sec findings retests --finding FINDING_ID
danmo-sec findings resolve --retest RETEST_ID --revision REVISION \
  --evidence "Reviewer verified fix and CI run ..."
```

解决时 Retest 和 Finding 在同一事务更新。后续扫描再次观察到同一 Fingerprint 会重新打开，历史 Occurrence 不被覆盖。

## API

- `GET /v1/findings/{id}`
- `POST /v1/findings/{id}/triage`
- `GET/POST /v1/findings/{id}/remediations`
- `GET/POST /v1/findings/{id}/retests`
- `POST /v1/retests/{id}/resolve`

## 验证与未实现范围

真实 PostgreSQL 测试覆盖分诊、Revision 冲突、Work Session 链接、Retest 幂等、still_present、not_observed、人工确认解决、重新打开、跨租户拒绝和审计事件。

尚未实现 Remediation Agent 写分支、真实 CI Runner、PR 自动创建/合并、动态漏洞验证或生产修复授权。人工提供的 CI 证据是可审计记录，不表示 Danmo Sec 已运行该 CI。