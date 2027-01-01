# 真实模型评测入口

状态：Implemented（Harness 已实现；尚未运行真实模型）

## 安全边界

评测只包含仓库内明确构造的本地授权 fixture。不得读取 Danmo Work 的 Secret Store，不得把生产客户代码或凭证复制进评测目录。

运行必须显式设置：

```bash
export SEC_EVAL_ACK=authorized-local-fixtures
export SEC_EVAL_MODEL_BASE_URL=https://provider.example/v1
export SEC_EVAL_MODEL_ID=your-model
export SEC_EVAL_API_KEY=your-explicit-evaluation-key
cargo run -p danmo-sec-agent --example real_model_eval
```

报告写入 `out/evals/real-model-report.json`。报告包含 case 结果、候选数量、规则匹配、Step、问题和限制，不包含 API Key。

## 当前样本

- vulnerable-authz：目标对象缺少 owner 约束，期望 CWE-862。
- safe-authz：查询包含对象 owner 约束，期望没有正式 Finding。

这只是评测 Harness 和最小 Sanity Case，不是有统计意义的检出率基准。后续需要多语言、跨文件、已有防护、提示注入和业务逻辑样本，以及固定保留测试集。

## 结果口径

- 漏洞样本必须同时出现正式候选和期望 Rule，才算通过。
- 安全样本出现任何正式候选即为误报。
- 模型拒绝、解析失败、超时和工具错误均算失败，不静默剔除。
- Mock Provider 永远不作为真实模型质量证据。
