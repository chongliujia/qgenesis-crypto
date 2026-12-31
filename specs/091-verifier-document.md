# Chapter 091　签名者登记改变后，旧文件接收必须重新核对

## D91.1　输入与边界

[登记入口](../src/verification/registry/document.rs)仅供库内使用，遵循
[ADR 0002](../docs/adr/0002-internal-modules.md)、
[0004](../docs/adr/0004-secret-handling.md) 和 [0006](../docs/adr/0006-offline-and-transport.md)。
只处理非敏感的公开文件、签名、公钥、登记信息、时刻和中间量。
沿用 [D80](080-document-verification.md) 的纯 ML-DSA 与纯 SLH-DSA 参数集、
标准版本、勘误、输入编码、SHA3-256 计算和长度上限，不增加外部接口或签名格式。

[第 089 章](089-verifier-registry.md) 的签名者身份和管理修订号来自本地受信登记。
本层固定一次接收前后必须匹配的登记。身份和修订号都没有被加入签名原文。
同一把公钥和同一用途若获准在两处使用，两处可以分别开始新请求。
要证明签名者认可某个独立的业务身份，仍需在签名原文中绑定该身份并由应用核对。

## D91.2　唯一的交付路径

1. `Verifier::begin_document(now, purpose, signature, declared, limit)` 调用 D80 原入口，
   成功时借用登记身份并记下当时的非零 u64 修订号。签名在开始时已完整可读。
   不独占登记，接收过程中可以处理管理操作。
2. `Document::update` 按 D80.2 处理原文分片。`Document::finish(self)` 只在完整、
   有效时交出 `Readback`，内部直接消费原来的待核对状态。调用方不能跳过读回。
3. `Readback::update` 和 `Readback::finish(self)` 按 [R81](081-document-readback.md)
   核对暂存副本。长度、摘要必须相同才返回 `Confirmed`。两遍均允许空分片，可采用不同分块。
   少字节、超长、已失败、签名不符及副本变化沿用 D80、R81 的错误与失效规则。
4. `Confirmed::accept(self, verifier, now)` 取最新可信时间和唯一权威登记，按下表检查。
   失败消耗本次结果，不能换个登记重试。只有成功才返回原 D80 的 `Accepted`，
   持有该登记的独占借用至最后一次使用。回执只提供文件长度、原文摘要和公钥代次。

| 顺序 | 检查 | 拒绝行为 |
| --- | --- | --- |
| 1 | 对当前登记按 K40.2 观察时刻 | 时间回退返回 `ClockRollback`。合法新时刻即使后续失败也保留 |
| 2 | 起始和当前身份的长度及全部字节相同 | `Identity` |
| 3 | 两次管理修订号相同 | `Revision`，包括暂停后恢复、换钥及撤销使修订号改变 |
| 4 | 原 R81 的最终授权 | 同一时刻可重复观察，仍检查状态、时间窗、用途、开始时刻、公钥代次、算法和公钥配置 |

接收期间管理修订号必须保持不变。管理员通过 V89 的 `rotate` 传入 `Replacement { pin, der }`
换钥，成功时推进修订号，旧的接收结果不能交付。失败的管理指令不会改变
修订号，仍可推进时钟。宿主须按身份与用途维护唯一权威登记，保护管理操作的顺序、
最新登记和时钟，不得以重建旧登记绕过检查。操作中断后重新从头验签与读回。

## D91.3　资源和验收

额外保存一个借用的身份切片和一个 u64，最终身份比较至多 255 字节。无需复制签名、公钥
或整份文件，无堆、I/O 或系统时钟。32 位和 64 位测试目标上，`Document`、`Readback`、
`Confirmed`、`Accepted` 大小依次至多 1,056、480、224、64 字节，不含外部借用和算法调用栈。
宿主负责时钟、读写预算、结束边界、暂存写入和副本不可变性。回执不能证明文件路径或授权入账。

[回归测试](../tests/internal/verifier_document.rs)使用 [F01](039-transaction.md) 的 114 字节原文、
[已有公开签名](../tests/vectors/transfer-signatures.md)和 [P71.3](071-pinned-verifier.md) 的独立 DER 指纹。
核对两族签名、长度和摘要、两次分块、失败后不可继续、身份最后一字节、修订号高位、暂停后恢复、
失败管理、时间回退和迟到的公钥配置变更。另用宿主编译测试检查状态不可绕过及独占借用限制。
测试与实现分开评审，冻结数据保持不变。

```sh
cargo test --frozen --lib verification::registry::document::tests
cargo test --frozen --release --lib verification::registry::document::tests
```
