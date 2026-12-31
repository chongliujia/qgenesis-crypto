# Chapter 069　用 DER 交换 ML-DSA 和 SLH-DSA 验签公钥

[内部转换](../src/verification/spki.rs)只处理公开、非敏感的字节和中间值。
调用方从可信配置选定 [Scheme](040-verification-keys.md)，每次只接收一个完整的
SubjectPublicKeyInfo（SPKI）。沿用[第 017 章](017-mldsa-verify.md)和
[第 018 章](018-slh-verify.md)的纯模式参数集与裸公钥布局。

## P69.1　参数集和唯一编码

依据 [RFC 9881（2025 年 10 月）§§2、4](https://www.rfc-editor.org/rfc/rfc9881.html#section-2)
及 [RFC 9909（2025 年 12 月）§§3、5](https://www.rfc-editor.org/rfc/rfc9909.html#section-3)。
依已核实的[勘误 8699](https://www.rfc-editor.org/errata/eid8699)，ML-DSA-87 公钥长度取
2592，拒绝附录 A 原值 2602。[勘误 8700](https://www.rfc-editor.org/errata/eid8700)
已核实，[8891](https://www.rfc-editor.org/errata/eid8891) 和
[8892](https://www.rfc-editor.org/errata/eid8892) 留待文档更新，均不改变 OID 数值。

AlgorithmIdentifier 只有 OID `2.16.840.1.101.3.4.3.x`，参数必须缺省。
表中 x 为十进制末段，对应下方编码里的一个字节。RFC 9909 也定义了 HashSLH-DSA，
这里仅接收表中的纯模式 OID。L 是裸公钥字节数。

| 参数集 | x | L | SPKI 字节数 |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 17 | 1312 | 1334 |
| ML-DSA-65 | 18 | 1952 | 1974 |
| ML-DSA-87 | 19 | 2592 | 2614 |
| SLH-DSA-SHA2-128s / 128f | 20 / 21 | 32 | 50 |
| SLH-DSA-SHA2-192s / 192f | 22 / 23 | 48 | 66 |
| SLH-DSA-SHA2-256s / 256f | 24 / 25 | 64 | 82 |
| SLH-DSA-SHAKE-128s / 128f | 26 / 27 | 32 | 50 |
| SLH-DSA-SHAKE-192s / 192f | 28 / 29 | 48 | 66 |
| SLH-DSA-SHAKE-256s / 256f | 30 / 31 | 64 | 82 |

BIT STRING 的第一个内容字节为 00，表示没有未用位。其后直接放裸公钥，
不得再套 OCTET STRING。两族的 AlgorithmIdentifier 都占 13 字节。
ML-DSA 的 BIT STRING 头占 4 字节，外层内容长 L+18。两个长度均用 82 加两个
大端字节。SLH-DSA 的 BIT STRING 头占 2 字节，外层内容长 L+16，两个长度均小于
128，各用一个字节。下列两行分别给出 ML-DSA 和 SLH-DSA 的 DER 布局。

```text
30 82 <L+18>  30 0b 06 09 60 86 48 01 65 03 04 03 <x>  03 82 <L+1> 00  <pk>
30    <L+16>  30 0b 06 09 60 86 48 01 65 03 04 03 <x>  03    <L+1> 00  <pk>
```

## P69.2　转换、失败和信任边界

- `scheme.spki_len()` 返回表中的整份长度。长度和前缀仅由选定参数集决定。
- `scheme.decode_spki(input)` 核对总长、完整前缀和裸公钥布局，成功时返回借用
  原输入中裸公钥的 `Some(pk)`。任何不符返回 `None`，不尝试裸格式或其他参数集。
- `scheme.encode_spki(raw, out)` 要求裸公钥符合该参数集布局、输出精确等长。
  所有检查通过后才写入，成功返回 `Some(())`。失败返回 `None`，输出逐字节不变。
- 长度上限 2614，前缀最多 22 字节。导入无需复制公钥，导出只复制一次公钥。
  不按外来长度分配或遍历，不使用堆、递归或 I/O。

两族裸公钥在对应长度下的所有位模式都能解码。同长度的 SLH-DSA 参数集可以共享
字节布局，裸字节本身无法说明算法。导入只检查编码，调用方须独立认证具体算法、
公钥和用途。SPKI 不携带消息上下文。交易验签仍按 [K40.2](040-verification-keys.md)
另传用途并核验原文。若应用预先持有整份 DER 的可信摘要，可按
[第 071 章](071-pinned-verifier.md)核对后再安装公钥。这里不处理 PEM、证书、
信任链、私钥或交易授权。

## P69.3　验收

[离线测试](../tests/internal/verification_spki.rs)使用 [OpenSSL 3.5.9 的公开样本](../tests/vectors/transfer-signatures.md)，
冻结文件 SHA-256 为 `5eb30e6de88f06f2c213447d88d7195ebf0076679d298e5a999c958e6e0d49fe`。
按 P69.1 独立列出 15 个前缀，逐字节核对 30 份导出，导入后交给原有公钥槽，
使用独立传入的 `QGX/TX/v1` 验证 114 字节原文。按 I70.2 分别交叉同组公钥、改变金额、
改用配置为 `QGX/TX/v2` 的槽，90 次均须得到签名无效。另测用途不符在验签前拒绝。
检查不同算法及同长度错配、前缀
逐位翻转、非最短长度、NULL 参数、额外封装、截断、尾随数据及失败时输出不变。
运行 `cargo test --frozen --lib verification::spki::tests` 和优化版本。
[第 070 章](070-signature-interop.md)另用 OpenSSL 复核 DER 与签名。
