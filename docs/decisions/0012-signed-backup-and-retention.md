# ADR 0012：OpenSSH 签名备份与本地保留边界

状态：Accepted  
日期：2027-01-01

## 背景

SHA-256 manifest 能发现意外损坏，但攻击者可以同时修改 payload 和 Hash。企业恢复还需要可重复的调度与保留，而不能依赖人工记得执行脚本。

## 决策

- 使用 OpenSSH Ed25519 的 `ssh-keygen -Y sign/verify`，固定 namespace `danmo-sec-backup-v1` 和 allowed-signers 身份。
- 签名覆盖 manifest 精确字节，manifest 继续认证各 payload 的 SHA-256/字节数；完成签名后写 `.complete`。
- 提供公钥即强制有效签名；已签名备份缺少公钥时拒绝恢复。无公钥的旧无签名备份仅作兼容路径，不视为生产认证。
- 调度采用单进程串行循环，成功后才按完成时间保留最新 N 份；只清理严格命名且完成的本地目录，不触碰未知或未完成数据。
- 不把签名描述为加密，不声称 PostgreSQL 与多个 Agent SQLite 构成跨库原子快照。

## 理由

OpenSSH 在目标开发和自托管环境广泛可用，避免引入新的 Python 加密依赖或受本机 LibreSSL 算法差异影响。明确公钥和完成标记边界可防止静默忽略签名及清理半成品。

## 后果

运维方需保护私钥、分发公钥并用 Supervisor 管理调度进程。当前不支持口令交互、HSM、远程签名、异地/WORM 存储和调度 HA；严格跨库恢复点需要停止写入。保留策略不是合规保留或不可删除承诺。

## 替代方案

- 仅使用 SHA-256：无法防御同时替换数据和 manifest。
- OpenSSL 命令：本机 LibreSSL 缺少 Ed25519，行为跨平台不一致。
- 新增 Python `cryptography` 依赖：可行，但扩大脚本安装和供应链要求。
- 直接建设分布式备份控制面：超出现有单 PostgreSQL/本地脚本阶段，且不能替代企业存储能力。

## 验证方式

Python 安全测试、真实签名恢复、篡改负向用例和同秒连续调度保留测试。详见 [签名备份与恢复](../operations/backup.md)。

## 相关文档

- [部署与配置](../operations/deployment.md)
- [威胁模型](../security/threat-model.md)
- [实现状态](../implementation-status.md)