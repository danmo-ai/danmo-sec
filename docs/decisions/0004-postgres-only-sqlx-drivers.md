# ADR 0004：使用 PostgreSQL 专用 SQLx Driver

状态：Accepted  
日期：2026-12-31

## 背景

SQLx 顶层 facade 在当前依赖图中引入 sqlx-sqlite，而 danmo-agent 的 rusqlite 使用另一版本的 libsqlite3-sys。两者具有相同原生 links，导致整个 Workspace 无法解析。

## 决策

Danmo Sec 直接依赖 sqlx-core 和 sqlx-postgres，只启用 PostgreSQL、Migration 和所需类型特性，不引入 SQLx 顶层 facade 或 SQLite Driver。

## 理由

- 保留 SQLx 的参数绑定、连接池、事务和 Migrator。
- 避免为依赖冲突修改 sibling danmo-agent。
- 产品业务数据库明确为 PostgreSQL，不需要多数据库抽象。

## 后果

Migration 使用静态 Migrator 注册，而非依赖顶层 facade 的 migrate! 宏。未来新增 Migration 必须显式注册并有真实 PostgreSQL 测试。

## 替代方案

- 升级/降级 danmo-agent rusqlite：侵入共享运行时，拒绝。
- 改用 tokio-postgres：可行，但当前专用 SQLx Driver 已满足需求且改动更小。
- 保留 facade 并等待上游版本对齐：阻塞交付，拒绝。