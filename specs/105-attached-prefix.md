# Chapter 105　一次读到两份载荷时，把下一份的开头留给调用方

## T105.1　同一工作区，两种交付约定

[内部接收状态](../src/verification/registry/attached.rs)沿用 [T103](103-attached-signature.md)
的非敏感数据边界、标准、参数集、长度、验签与重授权约束。配置由可信宿主预置。
按 [ADR 0002](../docs/adr/0002-internal-modules.md)、
[0004](../docs/adr/0004-secret-handling.md) 和 [0006](../docs/adr/0006-offline-and-transport.md)，
核心无 I/O，不解析交易帧头，不直接读取时钟。输入片段、回执和中间状态均限公开数据。
外部接口与编码不变。

`update(part)` 要求整片属于这份载荷，超长时仍然拒绝整片并永久终止。
`feed(bytes)` 用在宿主允许同一片包含后续输入时。设剩余量 R、片长 N。
先检查接收是否已终止，若已终止，空片也返回 `Aborted`。
其余情况恰好复制前 min(R,N) 字节到工作区，通过原有的严格更新逻辑写入。

| 条件 | 成功返回 | 调用方的责任 |
| --- | --- | --- |
| N < R | `Pending(R − N)`，类型为非零 usize | 整片已消费，补交更多数据 |
| N ≥ R | `Complete(&bytes[R..])` | 保留还未处理的输入，先调用一次 `finish` |

相等时余片为空。已经填满时再次喂入会原样借出整片，并不推进输入。
空片不会让缺字节的载荷结束。宿主在 Complete 后必须切换状态，禁止在同一接收对象上
对余片循环重试。调用方按自己的帧或批次约定处置余片，有限文件仍须检查末尾。
出错后丢弃相应流，不能跳过失败记录尝试同步。

## T105.2　长度、借用和验收

返回值必须被使用。余片借用本次输入，不借用登记、工作区或临时副本。
只计算不大于现有切片的前缀长度，先验边界后切分，差值不下溢。
每次接收合计复制至多 1,098,432 字节，余片不复制、不扫描。宿主另限片数、总字节数及时间。
Complete 只表示载荷已满，原文与签名仍须通过 T103 的终结、授权检查及签名验证。
验签完成时的回执、QGR1 摘要和登记借用均不改变。

[独立测试](../tests/internal/attached/prefix.rs)复用 T103 的公开向量、指纹和回执答案。
核对 15 个参数集、3,423 字节载荷的所有二段切法、连续载荷、空片与空原文、
工作区尾部、严格更新后的终止和登记变化。编译测试核对余片的来源及有效期。
实现、规格、测试及清单按 [ADR 0003](../docs/adr/0003-rust-verification.md) 分开评审。

```sh
cargo test --frozen --lib verification::registry::attached::tests::prefix::
cargo test --frozen --release --lib verification::registry::attached::tests::prefix::
```
