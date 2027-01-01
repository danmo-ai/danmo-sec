# Web 控制台

状态：Verified（构建、单元测试、真实浏览器流程、键盘路径与 axe 基础检查）

## 技术边界

- Vue 3 + TypeScript strict。
- sibling dq-ui：`@danqing/dq-tokens` 与 `@danqing/dq-ui`。
- OpenAPI 类型由 `contracts/m0-openapi.yaml` 通过维护中的 `@hey-api/openapi-ts` 生成。
- 不使用 React，不维护第二套组件系统。
- Native 入口复用 Danmo Work，见 ADR 0006。

## 已实现页面

- 总览：项目、活动扫描、最近审计和最近扫描。
- 项目与授权：创建项目/仓库、复制 Repository ID、创建被动 Engagement。
- 安全扫描：创建扫描、自动 Idempotency-Key、活动任务轮询、取消、展开结果。
- Finding：按项目过滤、证据详情、Revision 分诊、修复关联、独立 Retest、证据化解决和 SARIF 导出。
- 漏洞情报：来源状态与同步、Advisory 目录/详情、依赖快照和 Exposure。
- 审计：时间线、操作者、资源和事件数据。

所有数据来自真实 REST API，没有静态业务 Demo 数据。

## 身份与凭证

OIDC 模式接受具有正确 audience 的 Bearer Token。Development 模式使用本机组织/Subject/Role Header，并要求后端 SEC_DEV_AUTH=true。

身份配置只写入 sessionStorage，不写 localStorage。当前是 Token 接入，不包含完整 OIDC Authorization Code + PKCE 浏览器跳转流程。

## 开发

先启动 M0 Server，再运行：

```bash
cd web
npm ci
npm run dev
```

Vite 仅监听 `127.0.0.1:5173`，并将 `/v1` 和 `/healthz` 代理到 `127.0.0.1:7901`。

## 构建与检查

```bash
npm run build
npm test
npm audit
```

生产静态文件写入 `web/dist`。Server 设置：

```bash
export SEC_WEB_DIST=/absolute/path/to/web/dist
```

即可同源托管控制台和 API，无需额外 CORS。

## 验证边界

已验证 OpenAPI 类型生成、Vue 类型检查、Vite 生产构建、API Client/Session/App 的 6 个前端测试、`npm audit` 0 漏洞，以及真实业务 API 的联合 Smoke。桌面/移动 Playwright 流程和截图通过；登录、导航与新建项目支持 Tab/Enter 键盘路径；Login/Overview/Projects/Scans/Findings/Audit 七页通过 axe WCAG 2 A/AA 与 WCAG 2.1 AA 自动检查，0 violations，报告为 `out/web/accessibility.json`。自动检查不等于完整人工无障碍或视觉回归评审。