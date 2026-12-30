# Chapter 005　字节对齐的 SHA-3 与 SHAKE

依据[第五章公开版](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-005/)，
复用[第四章的完整置换](004-keccak-f1600.md)。
本章的库内一次性调用限定于非敏感的整字节消息、输出和中间状态。
库内调用者不能传入任意 rate、后缀、轮数或初始状态。

## 标准与接口

依据 [FIPS 202，2015 年 8 月版，第 4–6 节和附录 B](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf)。
[NIST 的勘误](https://csrc.nist.gov/pubs/fips/202/final)修正了附录 B 算法 10
中十六进制字符的遍历上界，导入样本时按 `i < 2m` 处理。NIST 的修订计划
不改变此处采用的 2015 年版契约。

私有 `hash` 模块中的 `sha3` 和 `shake` 选择固定实例，委托 `sponge` 管理状态、
编解码、填充和输出。`sponge` 只调用 `keccak::permute`，不依赖 `math` 或 `bitops`。
按 [ADR 0002](../docs/adr/0002-internal-modules.md)，章节示例中的公开函数
仅作为库内契约，不从库根导出。

| 实例 | 库内调用 | rate R（字节） | capacity（位） | 域后缀（写入顺序） | 后缀与首个填充位 |
| --- | --- | ---: | ---: | --- | --- |
| SHA3-224 | `sha3_224(&[u8]) -> [u8; 28]` | 144 | 448 | `01` | `0x06` |
| SHA3-256 | `sha3_256(&[u8]) -> [u8; 32]` | 136 | 512 | `01` | `0x06` |
| SHA3-384 | `sha3_384(&[u8]) -> [u8; 48]` | 104 | 768 | `01` | `0x06` |
| SHA3-512 | `sha3_512(&[u8]) -> [u8; 64]` | 72 | 1024 | `01` | `0x06` |
| SHAKE128 | `shake128(&[u8], &mut [u8])` | 168 | 256 | `1111` | `0x1f` |
| SHAKE256 | `shake256(&[u8], &mut [u8])` | 136 | 512 | `1111` | `0x1f` |

每行满足 `8R + capacity = 1600`。输入为任意合法字节切片，含空串。
固定摘要由返回类型确定长度。SHAKE 完整写入调用方提供的输出切片，
空输出合法且不写入任何字节。无其他长度参数，无部分字节输入或输出，
无可由调用方构造的非法配置，因而不需要错误分支。不得静默截断或因内容触发 panic。

## 状态与资源界限

1. **初始化。** 每次调用独占一个全零的 `[u64; 25]`。块内字节 `i < R`
   对应 lane `i / 8`，位偏移为 `8 * (i % 8)`。最大 lane 索引为 20，
   最大偏移为 56。按小端序显式读写，禁止依赖主机字节序。
2. **吸收。** 每个完整块只与前 R 字节异或，然后置换整个状态。
   对最后不足一块的 `t` 个字节先做异或，再把合并字节异或到位置 `t`，
   把 `0x80` 异或到位置 `R - 1`，最后置换一次。即使 `t = 0` 也执行此步。
   当 `t = R - 1`，两次异或落在同一字节，合并贡献为 `0x86` 或 `0x9f`。
3. **挤出。** 直接从最终状态读前 R 字节以内的输出。还有未写入的字节时才再次
   置换并从头读出。不得读出 capacity。[流式接口](016-streaming-shake.md)让终结操作
   消耗吸收状态，仅返回可继续读取的状态，禁止挤出后再次吸收。

对 n 字节输入和 d 字节输出，吸收需要 `floor(n/R) + 1` 次置换。
d 为 0 时无需额外置换，否则再执行 `floor((d - 1)/R)` 次。
例如 SHAKE256 输入 136 字节、输出 137 字节，共调用 3 次置换。
公式用于验收，遍历时按块推进，避免构造 `8*n`、`n+R` 等可能溢出的长度。
时间与输入和输出总量成线性关系。除调用方缓冲区和固定摘要外，
只需一个 200 字节状态、8 字节的尾部或输出转换临时值、固定宽度标量和置换临时空间，
禁止整条消息复制、堆分配和 I/O。
调用方负责限制工作量。实际栈和时延预算待目标平台测量。

## 验收

| 编号 | 判据 |
| --- | --- |
| S01 | 六个实例的参数和输出分别对照独立已知答案，覆盖空消息、短消息和长消息。逐字节验证非对称输入跨 lane 的读写，核对异或时 capacity 保持不变 |
| S02 | 对每个 R 验证输入长度 0、1、R−2、R−1、R、R+1、2R−1、2R、2R+1。另用逐位拼接后缀和 `pad10*1` 的 Rust 模型核对最终块、块数和两次异或重合的情况 |
| S03 | 两个 SHAKE 实例的输出覆盖 0、1、R−1、R、R+1、2R、2R+1。核对完整输出、相同输入的短输出前缀、置换次数和输出切片外的哨兵值 |
| S04 | SHA3-256 与 SHAKE256 取相同输入和相同输出长度，分别与各自的独立答案比较。仅检查两个结果不同无法判定后缀正确 |
| S05 | 在 debug 和 release 下运行必需测试。检查外部不可导入、无新增依赖、无输入触发的 panic。单独评审输入分类、输出和临时副本 |

## 独立样本来源

已核对 [NIST CAVP 字节向量](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program/secure-hashing)
的压缩包完整性和文件清单。下列 SHA-256 针对原始 ZIP。

| 用途 | 原始包 | SHA-256 |
| --- | --- | --- |
| S01、S02、S04 的固定摘要 | [sha-3bytetestvectors.zip](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/sha-3bytetestvectors.zip) | `cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c` |
| S01–S04 的可扩展输出 | [shakebytetestvectors.zip](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/sha3/shakebytetestvectors.zip) | `debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7` |

[冻结规则](../tests/vectors/README.md)记录了 46 组 NIST 和 15 组 OpenSSL 3.5.9
样本及转换规则，[摘要清单](../tests/vectors/SHA256SUMS)固定全部 61 组答案。
[已知答案测试](../tests/internal/fips202.rs)按实例核对输入、输出长度和每个输出字节。
响应文件中 `Len = 0` 时 `Msg = 00` 是占位符。另对文章开头的空串、单个零字节、
ASCII `00` 分别用 OpenSSL 3.5.9 的 `dgst -sha3-256` 核对前四字节。

[过程测试](../tests/internal/sponge_core.rs)按位构造六种实例每个合法尾长的填充，
比较吸收后的 200 字节，并核对 9 种输入长度与 7 种输出长度组合的置换次数。
用第三章的 24 个消息重算摘要，再将实际 SHAKE256 的五次完整置换和 512 字节输出
逐项与 NIST 样本比较。`abc` 的第 137 和 169 个输出字节取自冻结的两条 SHAKE 长输出。
可运行 `cargo test --frozen hash::` 一并检查置换、海绵过程和六个入口。
按 [ADR 0003](../docs/adr/0003-rust-verification.md)分开评审验收数据、
[必需测试清单](../xtask/src/inventory.rs)和实现。

本章没有随机源或秘密输入。用于密钥派生、秘密种子扩展等用途之前，须按
[ADR 0004](../docs/adr/0004-secret-handling.md)另行评审整个调用路径，包括置换、
状态副本、清理和侧信道证据。通过已知答案测试不构成安全批准。
