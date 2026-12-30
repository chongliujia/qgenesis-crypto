# 同一笔公开交易的 30 份签名

[冻结文件](transfer-signatures.txt)保存 OpenSSL 3.5.9 默认提供程序在
`darwin64-arm64-cc` 上生成的公开互操作样本。采用
[ML-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/) 和
[SLH-DSA](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-SLH-DSA/) 纯模式。
这组实验对应[第 023 章](../../specs/023-mldsa-sign.md)和
[第 024 章](../../specs/024-slh-dsa-sign.md)的公开验签部分。每种算法的
两种签名方式共用同一验签入口。仅凭公钥和签名无法确认
签名方使用了哪种随机源。样本不属于 NIST ACVP，也不提供库内签名、密钥生成、
交易授权或防重放的证据。

## 输入与导入记录

从仓库根目录运行 `cargo xtask transfer emit`，将标准输出按二进制保存。
[039 F01](../../specs/039-transaction.md) 给出完整字段布局。正文恰好 114 字节，
SHA-256 为 `1969e71c7a79842b396d6db3eec41ef44c9c50ef9307d70c3403f587f6a1da68`。
摘要只用于核对输入。签名和验签都把原文交给 OpenSSL，另外传入 9 字节 ASCII
上下文 `QGX/TX/v1`，由提供程序编码纯模式标识和上下文。

每个参数集使用两对独立的一次性测试密钥，分别用于默认随机化和显式确定性签名。
这遵循 [FIPS 205 §9.1](https://doi.org/10.6028/NIST.FIPS.205) 对 SLH-DSA
两种变体的密钥分离建议，ML-DSA 也采用相同的隔离方式。仅外部 OpenSSL 进程
读写临时私钥。目录权限为 0700，创建文件前设置 `umask 077`，每组结束即删除私钥。

对每把密钥，使用相同正文、上下文和选项签两次，逐份验签，比较整个签名文件。
60 份均通过验签，15 对默认签名各自不同，15 对确定性签名各自相同。
这些比较只在生成时执行。每对只保留第一次输出及其裸公钥，重复实验使用新密钥，
只能复核流程和判定。固定字节可用下文的公开复核步骤重验。

## 文件格式

文件共 15 行，1,319,304 字节。SHA-256 为
`5eb30e6de88f06f2c213447d88d7195ebf0076679d298e5a999c958e6e0d49fe`。
每行五列，以单个 ASCII 空格分隔，行末 LF，无表头。后四列均为小写十六进制。

```text
parameterSet defaultPublicKey defaultSignature deterministicPublicKey deterministicSignature
```

行序按公钥算法标识符 `2.16.840.1.101.3.4.3` 的十进制末段递增。
下表每格给出一份公钥或签名解码后的字节数。

| 参数集 | 末段 | 公钥 | 签名 |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 17 | 1312 | 2420 |
| ML-DSA-65 | 18 | 1952 | 3309 |
| ML-DSA-87 | 19 | 2592 | 4627 |
| SLH-DSA-SHA2-128s / SHAKE-128s | 20 / 26 | 32 | 7856 |
| SLH-DSA-SHA2-128f / SHAKE-128f | 21 / 27 | 32 | 17088 |
| SLH-DSA-SHA2-192s / SHAKE-192s | 22 / 28 | 48 | 16224 |
| SLH-DSA-SHA2-192f / SHAKE-192f | 23 / 29 | 48 | 35664 |
| SLH-DSA-SHA2-256s / SHAKE-256s | 24 / 30 | 64 | 29792 |
| SLH-DSA-SHA2-256f / SHAKE-256f | 25 / 31 | 64 | 49856 |

导入时独立的 Rust 程序按表核对 DER SubjectPublicKeyInfo 的完整前缀和长度。
AlgorithmIdentifier 仅含对应 OID，参数缺省。BIT STRING 的未用位数为零，
其余内容就是裸公钥。另核对两次签名长度、相等关系和两把公钥不同。
导入程序只处理公开文件，源码 SHA-256 为
`ca2a7a29bfd855a04841dc6d08f726e703ce642c97ced9ba77f5f3b179952c49`。

## 用公开文件复核

```sh
cargo test --frozen --lib tests::transfer_signatures
cargo test --frozen --release --lib tests::transfer_signatures
```

[离线测试](../internal/transfer_signatures.rs)独立拼出固定正文，按表检查字段长度，
分别调用[第 017 章](../../specs/017-mldsa-verify.md)和
[第 018 章](../../specs/018-slh-verify.md)的内部验签入口。
`ml_dsa_modes` 和 `slh_dsa_modes` 要求 6 份和 24 份签名全部返回 `Ok(true)`。

`transaction_binding` 分别取 ML-DSA-65 与 SLH-DSA-SHAKE-128s 的两种签名。
先复核原件，再逐项只改变一个条件，每次必须得到 `Ok(false)`。任何运行错误都使测试失败。

1. 偏移 98 的最低位取反，金额从 1250 变为 1251。
2. 偏移 106 的最低位取反，账户序号从 7 变为 6。
3. 上下文改成同长度的 `QGX/TX/v2`。
4. 签名首字节的最低位取反。
5. ML-DSA-65 改用 ML-DSA-44 验签，长度已经不符。SLH-DSA-SHAKE-128s
   改用 SLH-DSA-SHA2-128s 验签，公钥与签名长度都相同，仍须拒绝。

用外部 OpenSSL 复核时，取第 2、3 列或第 4、5 列还原二进制。
按上表重新封装公钥为 `pk.der`，签名保存为 `sig.bin`。对每组执行
[`pkeyutl`](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) 的同一条验签命令。

```sh
cargo xtask transfer emit > body.bin
openssl pkeyutl -verify -rawin -pubin -inkey pk.der -keyform DER \
  -pkeyopt context-string:QGX/TX/v1 -in body.bin -sigfile sig.bin
```

本次外部复核重新封装的 30 份公钥和签名与原始公开文件逐字节一致。
30 份签名全部通过，前四项改动共 16 例全部被拒绝。接受时退出码为 0、
标准输出为 `Signature Verified Successfully` 且标准错误为空。拒绝时退出码为 1、
标准输出为 `Signature Verification Failure`，标准错误为空或仅含签名验证失败的
提供程序诊断。其他结果视为实验错误。第五项由 Rust 单独检查，OpenSSL 从
公钥封装中读取参数集。

## 用独立临时密钥重复实验

仅在隔离测试目录内操作，使用全新合成密钥，不导入真实凭据。对每个参数集分别
执行以下两轮。每轮使用独立的临时子目录、同一份 `body.bin` 和新的测试密钥，
为退出及中断设置清理动作。以下命令展示默认轮的一次签名，`name` 取第一列。

```sh
umask 077
openssl genpkey -algorithm "$name" -out ephemeral.pem
openssl pkey -in ephemeral.pem -pubout -outform DER -out pk.der
openssl pkeyutl -sign -rawin -inkey ephemeral.pem \
  -pkeyopt context-string:QGX/TX/v1 -in body.bin -out sig.bin
```

默认轮不指定 `deterministic`。确定性轮仅在签名命令中增加
`-pkeyopt deterministic:1`。每轮将签名命令再执行一次，输出到另一个文件，
对两份输出分别运行上面的验签命令。任一命令失败即停止。每轮结束后移除临时私钥，
整个过程不记录私钥、种子或签名内部状态。
