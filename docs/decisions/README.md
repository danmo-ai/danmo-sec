# Architecture Decision Records

ADR 记录重要且难以逆转的决策，不记录日常实现细节。

## 状态

- Proposed：讨论中。
- Accepted：方向已接受。
- Superseded：被后续 ADR 替代，并链接新决策。
- Rejected：保留被拒绝原因。

## 索引

- [0001：独立 AppSec 产品](0001-independent-appsec-product.md) — Accepted
- [0002：内嵌 danmo-agent](0002-embed-danmo-agent.md) — Accepted
- [0003：安全边界由确定性代码负责](0003-deterministic-security-boundaries.md) — Accepted
- [0004：使用 PostgreSQL 专用 SQLx Driver](0004-postgres-only-sqlx-drivers.md) — Accepted
- [0005：按当前授权过滤启动恢复](0005-policy-filtered-startup-recovery.md) — Accepted
- [0006：dq-ui Web 控制台与 Native Work 入口](0006-web-console-and-native-work-entry.md) — Accepted
- [0007：固定边界、版本化 Skill 与单 Scan Goal](0007-versioned-skill-driven-review.md) — Accepted
- [0008：PostgreSQL Scan 租约与单调 Fencing Token](0008-postgres-scan-leases-and-fencing.md) — Accepted
- [0009：漏洞情报与代码 Finding 分离](0009-vulnerability-intelligence.md) — Accepted
- [0010：复扫缺席不自动证明漏洞已修复](0010-retest-resolution-evidence.md) — Accepted
- [0011：默认关闭的标准 OTLP 控制面观测](0011-standard-otlp-control-plane.md) — Accepted
- [0012：OpenSSH 签名备份与本地保留边界](0012-signed-backup-and-retention.md) — Accepted
- [0013：GitHub 固定 Commit 源码快照](0013-github-immutable-source-snapshots.md) — Accepted

新 ADR 使用 [模板](../templates/adr.md)。Accepted 不等于代码已实现；实现状态仍由路线图和专题文档记录。
