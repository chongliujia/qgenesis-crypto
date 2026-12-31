# Chapter 077　把同一条消息分段送入 SHA-3

沿用[第 005 章](005-sha3-shake.md)的 [FIPS 202，2015 年 8 月版，§4–6.1](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf)
及[附录 B 算法 10 的勘误](https://csrc.nist.gov/pubs/fips/202/final)，
十六进制字符按 `i < 2m` 遍历。分段属于库内约定，保留所有一次性调用和
[第 025 章](025-sha3-256-candidate.md)的可见性。依照
[ADR 0002](../docs/adr/0002-internal-modules.md) 和
[ADR 0005](../docs/adr/0005-language-bindings.md)，不开放外部接口。
输入、状态、中间值和输出仅限非敏感数据。涉及秘密的路径另受
[ADR 0004](../docs/adr/0004-secret-handling.md) 约束。

## H77.1　调用和所有权

| 库内类型 | rate R（字节） | capacity（位） | `finalize(self)` 返回值 |
| --- | ---: | ---: | --- |
| `crate::sha3::Sha3_224` | 144 | 448 | `[u8; 28]` |
| `crate::sha3::Sha3_256` | 136 | 512 | `[u8; 32]` |
| `crate::sha3::Sha3_384` | 104 | 768 | `[u8; 48]` |
| `crate::sha3::Sha3_512` | 72 | 1024 | `[u8; 64]` |

- `new() -> Self` 创建独占的全零状态，类型固定实例。字段私有，无 `Copy` 或 `Clone`。
- `update(&mut self, input: &[u8])` 按顺序吸收整个切片，不保存引用。任意合法字节
  切片均有效，包括空切片。零次调用和只传空切片都表示空消息。
- `finalize(self)` 消耗状态，只返回上表的数组。结果等于对全部输入按顺序拼接后
  做一次相应的 SHA-3。调用者不能再吸收或再次终结，也不能选择输出长度或取得读取器。
  不存在可传入的错误参数，不因输入内容返回错误、截断或 panic。

调用方须自行确定消息的边界、次序和完整性。发生读取错误或未收齐约定的字节时，
丢弃整个状态。空切片不表示消息结束。摘要本身不认证数据来源。

## H77.2　状态与资源

复用[第 016 章](016-streaming-shake.md)的海绵吸收逻辑。每次调用返回时，
块内位置 p 满足 `0 <= p < R`，最多追加 `R − p` 字节再置换，随后从零继续。
最大字节偏移 143，对应最大 lane 下标 17，小端移位最多 56 位。终结时在位置 p
异或 `0x06`，在 R − 1 处异或 `0x80`，然后置换。只剩一个位置时两者合为
`0x86`。恰好满块时仍需一个填充块。四种摘要都短于各自的 R，输出无需再次置换。

总输入 n 字节、k 次更新时置换 `floor(n/R) + 1` 次，时间为 O(n + k + 1)。
实现只记录块内位置，不累计 n。调用方限制总字节数和调用次数。每个对象只保存一个
200 字节的置换状态、位置和实例，不另存消息或完整分块，不分配堆内存或执行 I/O。
对象在本地 64 位目标上为 216 字节。该数值不涵盖置换临时空间、按值移动和返回数组，
也不约定跨平台的内存布局。

## H77.3　独立答案与边界

沿用[既有来源](../tests/vectors/README.md)和 [SHA-256 清单](../tests/vectors/SHA256SUMS)。
[库内测试](../tests/internal/incremental_sha3.rs)按以下方式逐字节比较摘要。

| 测试 | 验收范围 |
| --- | --- |
| `fixed_answers_at_every_cut` | `sha3-shake.txt` 前 36 条。各实例长度 0、1、R−2、R−1、R、R+1、2R−1、2R、2R+1，穷举 4,592 个两段切点，穿插空更新 |
| `incremental_interop_answers` | `sha3-256-interop.txt` 的 241 条答案，分别按单字节和 137 字节分段，第 239 行另按 135、1、1 字节分段 |
| `large_public_stream` | 四个实例交错吸收相同的 1,048,577 字节公开消息，对照下述独立答案 |
| `independent_state_bounds` | 空消息、交错更新、复用输入缓冲区和各状态对象的大小 |
| `five_frame_file` | [第 076 章](076-stream-interop.md)的五帧公开文件及追加一个 LF 后的文件，分别在块末前一字节和块末结束 |

[编译检查](../xtask/src/verification.rs)的 `incremental_states_are_unique`
先编译可用的对照程序，再要求四种状态均不满足 `Copy` 或 `Clone`（E0277），
并以 SHA3-256 确认重复终结因值已移动而失败（E0382）。

长样本由字节 `00` 至 `ff` 顺序重复 4,096 次，再追加一个 `00` 组成。
用 OpenSSL 3.5.9 的 `dgst` 独立取得下列答案，测试直接使用常量，不调用外部程序。

```sh
for alg in sha256 sha3-224 sha3-256 sha3-384 sha3-512; do
  perl -e 'print pack("C*",0..255) x 4096, "\x00"' | openssl dgst "-$alg"
done
```

```text
SHA2-256 607deb6eccbc844880b9d7b523751a4cdba0452727b885c74264bfe1fb7843e2
SHA3-224 cbc022ed30719b746452e1517b44f1e8374a6f9081c6adf9c0ac3353
SHA3-256 bda1ee9d57d2d9dd10d152a3373c82aaeaec57f854e33a3b1df89cc3e7718d1a
SHA3-384 fc93a146380e1b5d608876e6bdbb5e2f750d2d42abe826698419921cbbfe23c51e9fb1f57a6f07069cda4c98b67d377b
SHA3-512 2eeda88943ef382ddc0de94b604eafe653e9e473b53dfd5dc23a1ca724983b081731d72a2a8ab5cb7b1b552c6ff0e9e94f388b720673d1be8687262683362406
```

五帧文件按接收顺序保留长度头和重复帧。用第 076 章的独立 Python 程序构造输入，
再用 OpenSSL 3.5.9 计算 SHA3-256。Rust 测试复用同一块 3,427 字节缓冲区逐帧写入。
这里只核对完整字节流的摘要，不替代验签、授权或交易去重。

```sh
python3 tests/interoperability/transfer_reference.py emit | openssl dgst -sha3-256
{ python3 tests/interoperability/transfer_reference.py emit && printf '\n'; } | openssl dgst -sha3-256
```

| 字节数 | SHA3-256 |
| ---: | --- |
| 17,135 | `f53a222b690d8fa905ebaed37d401462fdecabb73b4d526018615d44a189125e` |
| 17,136 | `4bf22bae93412e250527dcfc93533125def8add41064dfeff9f7999c359764b4` |
