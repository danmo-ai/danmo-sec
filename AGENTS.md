# AGENTS.md — Danmo Sec

## Current phase

M0-A core implementation plus scoped vulnerability-intelligence/Exposure support. Domain, Policy, Findings, PostgreSQL Store and the read-only EmbeddedAgent runner exist. The M0 HTTP server and CLI exist and the PostgreSQL/EmbeddedAgent smoke chain is verified. Single-process startup recovery with policy-filtered danmo-agent recovery exists. Cursor pagination and real SIGKILL recovery are verified. Versioned security-review Skill (System invariants + Skill workflow + one Scan Goal) is verified. Persistent SSE and unknown-kid JWKS refresh are verified. PostgreSQL multi-instance scan leases/fencing, real two-process failover and OIDC negative REST coverage are verified. Web keyboard paths and seven-page axe checks pass. Readiness, database stop/start recovery, scoped control-plane OTLP export and real PostgreSQL/Agent backup-restore are verified; Agent/model/Worker telemetry, backup encryption/offsite storage and production DR remain open. Finding remediation/retest workflows are verified, but automatic branches/CI/PR merging are not implemented. Real-model evaluation and production HA remain open; real Work-process expert delegation is verified, while egui UI, repair collaboration and production OIDC injection remain open. GitHub immutable source import is verified locally with real PG/Scan; public anonymous verification is rate-limit blocked. Intelligence is verified within docs/intelligence.md limits; long-running feeds and production scale are not assumed. Transactional audit persistence exists. Do not describe planned services or deployment as implemented. Keep docs/implementation-status.md synchronized with actual evidence.

## Repository guidance

- Product and architecture documents use Chinese unless quoting an API, protocol or code identifier.
- Code, identifiers, log messages and API fields use English when implementation begins.
- Keep documents concise and linked; do not duplicate a complete design in multiple files.
- Every capability must be distinguishable as Proposed, Accepted, Implementing, Implemented or Verified.
- Update docs/decisions for consequential or hard-to-reverse choices.
- Update docs/roadmap.md and the affected design document in the same change when scope changes.

## Architecture invariants

- Embed danmo-agent; do not fork its Agent Loop.
- Danmo Sec owns tenant, engagement, scope, scan, finding, evidence and audit state.
- The model never grants itself permission or expands scope.
- Domain state and authorization are checked outside prompts and tools.
- No general host shell is exposed to the security agent.
- Source, tool output, web content and logs are untrusted input.
- Tenant organization IDs come from authenticated identity, not request JSON.

## Web console

- Use Vue 3 and sibling dq-ui (@danqing/dq-tokens / @danqing/dq-ui); do not introduce React or a second component system.
- Generate frontend API types from contracts/m0-openapi.yaml.
- Browser credentials use sessionStorage only, never localStorage. Vite proxy is development-only; SEC_WEB_DIST serves the same-origin build.

## Engineering baseline

Before adding code, read docs/engineering/coding-standards.md and docs/engineering/testing-and-evaluation.md. When code exists, the required local gate is:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Also validate Markdown relative links after documentation changes.
