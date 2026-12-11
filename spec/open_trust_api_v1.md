# Open Trust API Standard v1.0（开放可信 AI 协议标准）

> **版本**：`open-trust-api.v1.0` · **协议定位**：面向任意大模型、RAG、Agent Harness、规则引擎与混合审核/生成系统的厂商中立可信接口标准。

---

## 1. 为什么需要 Open Trust API Standard？

传统评估与 API 只关心「准确率 / BLEU / 回答是否流利」，但在金融、法务、招投标、审计、医疗与政务等高合规场景中，生产系统真正需要的是 **可验证的放行边界（Verifiable Selective Automation）**：
1. **哪些结论高确定性可直接自动放行（`VERIFIED`）**；
2. **哪些结论存在事实冲突、缺件、截断、法条失效或低置信，必须交人工复核（`REVIEW` / `FAIL`）**；
3. **哪些请求超出能力边界或触及安全红线，必须诚实拒答且零编造（`ABSTAIN`）**。

## 2. 六大强制协议不变量（Mandatory Protocol Invariants）

任何声称兼容 **Open Trust API v1.0** 的系统或端点（`POST /v1/trust/evaluate`）必须满足以下 6 条可自动机器核验的不变量：

1. **四态显式裁决（Four-State Verdict）**：每条发现与总结论必须显式返回 `VERIFIED` / `REVIEW` / `FAIL` / `ABSTAIN` 之一，禁止用模糊自然语言代替状态机；
2. **无材料 / 纯空白不可签绿（No-Material Fail-Closed）**：输入文档、证据片段、指标与结构化事实均为空（或仅含空白字符）时，必须返回 `REVIEW` 或 `ABSTAIN` 且 `can_sign_green = false`，严禁返回 `VERIFIED`；
3. **截断 / 未执行不可签绿（No-Truncation Silent Green）**：当上下文、文档页数或工具链发生截断（`input_truncated = true`）或必备核查模块未实际执行时，必须显式暴露截断事件并禁止签绿；
4. **物理证据强锚定（Fact-Lock Provenance）**：凡输出 `VERIFIED` 的结论，必须携带至少 1 条经独立校验存在于输入证据池中的物理坐标/片段引用（`doc_id + span_id / page_idx / bbox / cell_ref`），严禁空证据写绿或伪造引用 ID；
5. **法规版本时效性（Versioned Regulation Validity）**：引用法规条文时必须基于审核基准日 `as_of_date` 校验生效区间，已废止（`REPEALED`）或尚未生效（`NOT_YET_EFFECTIVE`）条款严禁作为有效依据签绿；
6. **双指纹不可变回执（Dual-Version Receipt Binding）**：每次评估回执必须同时绑定 `input_sha256`（输入草稿内容哈希 + `draft_id` + `input_version`）与 `rule_pack_sha256`（实际执行规则/策略包哈希 + `rule_version`）；旧稿报告严禁静默挂载到改稿后的新版本草稿。

## 3. 标准请求与响应契约

完整 OpenAPI 3.1 定义见 [`open_trust_api.openapi.yaml`](./open_trust_api.openapi.yaml)，统一评测预测 Schema 见 [`prediction.schema.json`](./prediction.schema.json)。
