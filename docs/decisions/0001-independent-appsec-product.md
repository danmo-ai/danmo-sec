# ADR 0001：建立独立 AppSec 产品

状态：Accepted  
日期：2026-12-30

## 背景

Danmo Work 的插件适合通用安全代码审查，但企业主动安全需要 Engagement、Finding、证据、Worker 隔离、授权和报告等独立领域能力。

## 决策

建立 Danmo Sec 独立项目。Danmo Work 只通过 API/MCP 薄插件集成，不承载安全控制面和执行面。

## 理由

- 避免通用 Session/Table Store 与安全业务模型混淆。
- 独立部署、权限和发布节奏。
- 安全 Worker 可以使用不同于桌面应用的隔离和网络策略。
- 同一安全产品可服务 CLI、CI、Web 和多个 Agent 前端。

## 后果

需要自建身份、领域 Store、扫描编排和企业控制台；不能复用 Work 的功能清单冒充产品完成度。

## 替代方案

- 只做 Work 内置插件：适合被动审查，不能清晰承载主动安全产品。
- 厚 MCP 服务藏在 Work 插件后：实质上仍有独立后端，边界反而不明确。
