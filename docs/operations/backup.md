# 签名备份、调度与恢复

状态：Verified（本机 OpenSSH 签名、单进程调度和真实 Podman 恢复；生产灾备未验收）

## 密钥与签名

使用 OpenSSH Ed25519 和固定 namespace `danmo-sec-backup-v1`，不引入第三方 Python 包：

```bash
ssh-keygen -t ed25519 -N '' -C danmo-sec-backup \
  -f /secure-keys/danmo-sec-backup
```

私钥只保存在备份执行方可读的位置；公钥分发给恢复验证方。脚本要求私钥可非交互读取且确为 Ed25519，不支持口令交互、HSM 或远程签名服务。

`backup --signing-key` 对 `manifest.json` 的精确字节生成 `manifest.json.sig`。manifest 记录算法和 namespace，所有业务文件继续带 SHA-256 和字节数；全部完成后才写入 `.complete` 标记。签名不提供加密，备份仍包含敏感业务与运行数据。

```bash
python3 scripts/backup_restore.py backup \
  --container danmo-sec-postgres \
  --database danmo_sec --user danmo_sec \
  --output /secure-backups/manual-2027-01-01 \
  --data-store control-a=/var/lib/danmo-sec/control-a \
  --data-store control-b=/var/lib/danmo-sec/control-b \
  --signing-key /secure-keys/danmo-sec-backup

python3 scripts/backup_restore.py check \
  --backup /secure-backups/manual-2027-01-01 \
  --public-key /secure-keys/danmo-sec-backup.pub
```

`check` 在启动恢复环境前完成验签和所有 manifest 文件校验。`verify` 执行同样检查后再恢复。提供 `--public-key` 时缺少签名、签名无效、声明不符或文件 Hash 不符均失败；已签名备份不提供公钥也会失败。为兼容早期备份，不指定公钥时仍允许无签名 manifest，这不提供来源认证，生产恢复应始终指定公钥。

## 调度与保留

```bash
python3 scripts/backup_restore.py schedule \
  --container danmo-sec-postgres \
  --database danmo_sec --user danmo_sec \
  --output-root /secure-backups/danmo-sec \
  --interval-seconds 86400 --retain 7 \
  --data-store control-a=/var/lib/danmo-sec/control-a \
  --data-store control-b=/var/lib/danmo-sec/control-b \
  --signing-key /secure-keys/danmo-sec-backup
```

调度器立即执行一次，然后按间隔串行执行；`--once` 用于定时器或验证。只有成功周期才执行保留清理，失败周期会删除本次未完成目录并在常驻模式下继续下一轮。

保留清理仅处理 Root 下名称符合 `backup-YYYYmmddTHHMMSSZ-<id>` 且具有 `.complete` 的目录，按完成标记的纳秒修改时间保留最新 N 份。未知目录、未完成目录和 Symlink 不删除。Root 必须为可信本地目录，脚本设置为 0700；同一 Root 只运行一个调度器，当前没有分布式锁、对象存储保留或 Legal Hold。

## 恢复与一致性

在 `verify` 原参数基础上增加 `--public-key /secure-keys/danmo-sec-backup.pub`。恢复会创建全新 Podman PostgreSQL，执行 custom dump 恢复和指定 Agent SQLite 还原，再检查 Ready、Project、Scan、Advisory、Exposure、resolved Finding、Audit 和情报来源。

PostgreSQL custom dump 和各 SQLite online backup 各自一致，但不是跨库同一时刻的原子快照。需要严格跨库恢复点时应先停止控制面写入，再执行备份。源码仓库与 CVE Git 缓存不在备份内，必须另行恢复或重新同步。

## 验证与边界

- 7 个 Python 测试覆盖真实 OpenSSH 签名、manifest/payload 篡改、降级拒绝、Ed25519 密钥类型、公钥格式、Symlink 路径拒绝和保留边界。
- 完整 Smoke 验证带签名备份的新实例业务恢复、篡改拒绝、连续两轮真实 PostgreSQL 调度、同秒时保留最新备份及最终签名检查。
- 尚未实现备份加密、异地复制、WORM、密钥轮换/HSM、跨库原子快照或调度 HA；生产灾难恢复、RPO/RTO 和异地恢复仍未验收。