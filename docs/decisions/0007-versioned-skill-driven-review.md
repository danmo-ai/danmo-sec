# ADR 0007：固定边界、版本化 Skill 与单 Scan Goal

状态：Accepted  
日期：2026-12-31

## 背景

M0 最初使用固定 System Prompt 启动一次 Agent Run，由 Loop 内多 Step 完成审查。它不是单次 LLM 请求，但审查方法与 System Prompt 混合，版本化和复用不足。

## 决策

采用三层职责：

- System Prompt：只读、安全边界、不可信输入和输出硬约束。
- 版本化 security-review Skill：工作流、跨文件追踪、选择性检查和报告细节。
- 单 Scan Goal：用户目标、仓库版本和项目上下文。

Skill 通过 danmo-agent SkillProvider + skill_grants + read_skill 按需读取，不在每个 Goal 后追加隐藏 Turn。恢复使用原 Run 的 Journal/Checkpoint，不追加新 Goal。

## 可审计性

- Skill 资源包含语义版本。
- 内容 Hash 同时进入 ScanRun 和 Provider Snapshot。
- 同一 Scan 重试/恢复保持相同 Goal 和 Skill 配置。
- 真实修复或复测使用独立 Remediation/Retest 运行，不修改历史扫描意图。

## 验证

- SkillProvider 版本、Hash、资源读取和未授权拒绝测试。
- Mock Provider 执行 read_skill → read_file → Finding。
- 完整 Smoke 验证 Scan 包含 skillVersion=1.0.0 和 64 位十六进制 Hash。
