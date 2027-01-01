# ADR 0006：dq-ui Web 控制台 + Danmo Work Native 入口

状态：Accepted  
日期：2026-12-31

## 背景

主流 Coding Agent 的桌面体验适合本地仓库、个人模型和实时修复；企业安全协作则需要共享 Finding、授权审批、扫描队列、RBAC 和审计。两者不是互斥选择。

## 决策

Danmo Sec 采用混合入口：

- Vue 3 + TypeScript Web 控制台是团队事实中心。
- Web 组件复用 sibling dq-ui 的 @danqing/dq-tokens 与 @danqing/dq-ui，不另建 React 组件系统。
- Danmo Work Native 通过后续薄插件访问 Danmo Sec API，负责本地仓库、Agent 对话、修复和复测协作。
- 不另建一套 Danmo Sec Native UI。
- 主动安全执行仍由授权隔离 Worker 承担，不因 Native 运行而绕过边界。

## 后果

Web 与 Native 都必须使用同一 API、身份和领域状态，不能各自保存一份 Finding。浏览器 Token 仅允许 sessionStorage，不使用 localStorage；生产控制台采用同源静态部署，Vite 代理只用于开发。dq-ui 的构建产物和主题契约是 Web 的固定依赖。

## 验证

Web 已通过 OpenAPI 类型生成、单元测试、Vue 类型检查、构建、真实 API 联调及桌面/移动 Playwright 验收。Native 插件和 MCP 桥接已通过协议测试、真实 API Smoke 及真实 Work 进程的 team→专家→审批→MCP 查询验收；egui 桌面 UI、修复协作和生产 OIDC 注入仍需单独执行。
