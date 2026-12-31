# Chapter 073　从字节流中读出一笔带签名的交易

## T73.1　帧与可信配置

[第 036 章](036-tls-frames.md)的合成帧与这里的签名帧分别运行。
[共用读写函数](../tests/support/signed_stream.rs)只编入宿主工具和核心库的测试，
不向外提供 API。按 [ADR 0006](../docs/adr/0006-offline-and-transport.md)
只接触公开测试数据，可接收有限文件、管道或已解密的有序流。
[TCP 分段](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.7)与应用帧边界无关。

设 S 为可信配置选定的纯模式签名字节数。整帧共 118 + S 字节。

| 字节区间，右端不含 | 内容 |
| --- | --- |
| 0..4 | 大端 u32，值为 114 + S，不含头本身 |
| 4..118 | [F01](039-transaction.md) 格式的 114 字节正文，金额与序号仍为小端 u64 |
| 118..118+S | 对这份正文的原始签名，S 字节 |

S 只允许下表九种值，覆盖 [15 个参数集](../tests/vectors/transfer-signatures.md)。
流上没有算法、公钥、用途或代次字段。同长的签名可能来自不同算法，禁止从长度推断算法。
当前公钥按[预置配置](071-pinned-verifier.md)选定。验签原文不含长度头，
上下文 `QGX/TX/v1` 单独传入。收到完整帧只表示字段齐全，
仍须[验签和核对账户](042-verified-transfer.md)。

| 参数集 | S | 头部十六进制 |
| --- | ---: | --- |
| ML-DSA-44 | 2420 | 00 00 09 e6 |
| ML-DSA-65 | 3309 | 00 00 0d 5f |
| ML-DSA-87 | 4627 | 00 00 12 85 |
| SLH-DSA 两族的 128s | 7856 | 00 00 1f 22 |
| 128f | 17088 | 00 00 43 32 |
| 192s | 16224 | 00 00 3f d2 |
| 192f | 35664 | 00 00 8b c2 |
| 256s | 29792 | 00 00 74 d2 |
| 256f | 49856 | 00 00 c3 32 |

## T73.2　读写结果与上界

- 读写前拒绝不支持的 S，返回 `InvalidInput` 且不触发 I/O。每帧仅需一个 4 字节头，
  正文与签名使用调用方固定数组，合计至多 49,970 字节。禁止按外部长度分配。
- `read_frame` 只在帧边界读到 EOF 时返回 `Ok(false)`。已读到帧的任一字节，
  其余部分遇到 EOF 则为 `UnexpectedEof`。头部值必须与所选尺寸完全一致，
  不符返回 `InvalidData`，仅消费 4 字节。成功返回 `Ok(true)` 时恰好填满两个数组，
  不读取下一帧。由调用方限制帧数和总字节数，按需另查 EOF，禁止把提前结束当作完整批次。
- `write_frame` 分三段写完一个帧，调用方负责检查最终刷新、关闭及传输结果。
  读写均重试 `Interrupted` 并处理短读短写，非空写入无进展时返回 `WriteZero`。
  其他错误直接返回，可能已经读写部分字节。此时调用方须丢弃该帧缓冲并终止当前流，
  不得重新寻找头部、验签或提交该帧。参考
  [Read](https://doc.rust-lang.org/std/io/trait.Read.html#method.read_exact) 与
  [Write](https://doc.rust-lang.org/std/io/trait.Write.html#method.write_all)。
- 假设阻塞或有限输入。宿主负责超时、连接数和总工作量。函数不实现 TLS 或回退恢复，
  不把成功写入等同于对端已接收、验签或入账。

## T73.3　独立验收

[读写测试](../tests/internal/signed_stream.rs)逐项对照手写头部，
核对短读短写、连续两帧、截断、非法长度、输入输出失败和中断重试。
复用 [OpenSSL 3.5.9 的冻结样本](../tests/vectors/transfer-signatures.md)，文件 SHA-256 为
`5eb30e6de88f06f2c213447d88d7195ebf0076679d298e5a999c958e6e0d49fe`。
取第 2 行和第 15 行的第 3 列，按 T73.1 手工拼接表中帧头、F01 各字段与签名字节，
使用 OpenSSL 3.5.9 的 `dgst -sha3-256` 独立计算整帧摘要，不调用待测函数。

| 完整帧 | 字节数 | SHA3-256 |
| --- | ---: | --- |
| ML-DSA-65 | 3427 | `5061597ea24568910dab87b74fe2e7e46bc6f922b9f05ed138c1524622964d77` |
| SLH-DSA-SHAKE-256f | 49974 | `78bf23583880f5c738d0845efe90aaae4bb107518f7cb8c246d25d3f967e01a0` |

分别将完整帧切成最多 1,500 和 16,384 字节的连续输入片段，另测单字节输入，
还原后在 Rust 中验证签名。片段是人为设置的流边界，不代表实测网络分段。
运行 `cargo test --frozen --lib tests::signed_stream_cases` 及对应的 `--release` 版本。
