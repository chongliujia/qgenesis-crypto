# Chapter 025　用 241 组已知答案核对 SHA3-256 候选入口

## 调用契约

`crate::sha3::sha3_256` 是[第五章](005-sha3-shake.md)同一个函数的库内路径。
签名固定为 `fn(&[u8]) -> [u8; 32]`。按 [ADR 0002](../docs/adr/0002-internal-modules.md)
和 [ADR 0005](../docs/adr/0005-language-bindings.md) 保持外部不可见，
用库根的 `compile_fail` 示例检查这一点。公开接口和各语言的实物验收另见
[绑定草案 I01–I04](bindings/sha3-256.md)。

- 消息、状态、临时值和摘要限于非敏感数据。接受任意合法的完整字节切片，
  包括空串、内嵌零和非 UTF-8 字节。调用期间只读借用，返回后不保留引用。
  不添加换行、终止符或文本编码。结果是原始 32 字节，显示成十六进制才占 64 个字符。
- 输入长度由切片给出，输出长度固定。没有无效配置、部分写入或错误码。
  对任何合法输入均不得截断或因消息内容触发 panic。
- 沿用 [FIPS 202，2015 年 8 月版，第 6.1 节](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf)
  及[附录 B 勘误](https://csrc.nist.gov/pubs/fips/202/final)。
  每块吸收 136 字节，容量为 512 位，合并后缀和首个填充位的字节为 `0x06`。
  每次调用独占 200 字节状态和固定大小的临时空间，不复制整条消息。
  对 n 字节恰好执行 `floor(n/136) + 1` 次置换，整块结束也需要填充块。
  调用方负责限制工作量。

## 从独立来源恢复答案

[冻结文件](../tests/vectors/sha3-256-interop.txt)按以下顺序合并。
原始 [NIST CAVP 字节向量包](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip)
的 SHA-256 为 `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c`。
以下两个原文件的摘要在解压后、转换换行前计算。

| 行号 | 来源与顺序 | 原文件 SHA-256 或复算方法 |
| --- | --- | --- |
| 1–137 | `SHA3_256ShortMsg.rsp` 的全部记录，每条递增一字节，从 0 到 136 | `e75b1ded16e9862eaaef9ad9b89402b9832f86fe818292634b2e54dc6b3540ff` |
| 138–237 | `SHA3_256LongMsg.rsp` 的全部记录，长度为 `273 + 137*i` 字节，i 取 0 到 99 | `741b75d093aeb1de3536681b5e7e65090a5eca8015eb75c5f9be0feda47660d5` |
| 238 | [第三章](../tests/internal/hamming.rs)的 `abc` 和 `ABC_DIGEST` | `printf abc \| openssl dgst -sha3-256` |
| 239–241 | 依次取 137、271、272 字节，每条从 i = 0 开始，第 i 字节为 `i % 256` | 将原始字节送入 `openssl dgst -sha3-256 -binary` |

从 NIST 每条记录读取 `Len`、`Msg`、`MD`。确认位数 `Len` 能被 8 整除，
再换算为字节数。仅在 `Len = 0` 时丢弃占位的 `Msg = 00`。例如第 20 行
`Len = 152` 对应 19 字节，`d751ccd2cd65f27db539176920a70057a08a6b`
在偏移 14 处有一个零，后面的四个字节仍要参与计算。

每行依次写十进制字节数、消息和摘要，用单个 ASCII 空格分隔。
长度没有符号或多余的前导零。后两列用小写十六进制，空消息单独写成 `-`。
文件没有表头，每行以 LF 结束，含最后一行。文件 SHA-256 为
`be328ccaf839b6acc3e8cde6d757bdae1b8f57ad6bed86ccf2fe257b480b72c8`。
这与[绑定草案](bindings/sha3-256.md)采用 OpenSSL 3.0.12 补足边界时记录的摘要相同。
冻结时对所有原始消息分别用 OpenSSL 3.5.9、Python 3.11.5
[`hashlib.sha3_256`](https://docs.python.org/3/library/hashlib.html)
和 Go 1.25.2 [`crypto/sha3.Sum256`](https://pkg.go.dev/crypto/sha3#Sum256)
核对了 241 个摘要。禁止用待测实现重建期望值。

## 离线验收

运行 `cargo test --frozen --lib hash::interop_tests`，再加 `--release` 重跑。
[测试](../tests/internal/sha3_interop.rs)只读取编译时嵌入的公开数据。
13,836 字节的上限来自最后一条 NIST 长消息，仅限制测试的解码缓冲区。

| 编号 | 测试 | 判据 |
| --- | --- | --- |
| P01 | `all_candidate_answers` | 核对记录顺序、长度、总数、补充消息构造和全部 32 字节答案 |
| P02 | `rejects_invalid_records` | 拒绝非规范长度、错误空串、错列、非小写十六进制、长度不符、超限或缺失记录 |
| P03 | `repeated_and_concurrent_calls` | 对 0、19、135、136、137、271、272、273 字节消息重复和并发调用，逐次核对结果和输入 |

按 [ADR 0003](../docs/adr/0003-rust-verification.md) 单独评审数据、验收测试和清单。
上述复核仅覆盖库内路径及公开输入的功能正确性。外部包、链接、错误映射和内存边界
需要各自的验收，不能由参考工具的运行结果代替。涉及秘密的调用另按
[ADR 0004](../docs/adr/0004-secret-handling.md) 评审。

[第 065 章](065-rust-consumer.md)复用上述三个测试，补充带类型的调用示例与八个起点的切片检查，
并独立编译外部调用方。外部导入权限与库内摘要正确性分别记录。
