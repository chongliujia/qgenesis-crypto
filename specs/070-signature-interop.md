# Chapter 070　用 OpenSSL 复核 30 份交易签名

从仓库根目录运行 `cargo xtask signature-interop`。按照
[ADR 0003](../docs/adr/0003-rust-verification.md) 和
[ADR 0006](../docs/adr/0006-offline-and-transport.md)，
[宿主工具](../xtask/src/signature_interop.rs)只读取仓库中的公开样本。
命令不接收外部路径、密钥或正文，不生成密钥、不签名，也不调用交易执行入口。

## I70.1　确定公钥和待验消息

沿用 [017](017-mldsa-verify.md) 和 [018](018-slh-verify.md) 的 FIPS 204、
FIPS 205 版本、勘误和纯模式约定。先校验向量清单，再精确执行
[第 069 章](069-verification-spki.md)的 `verification::spki::tests::all_frozen_signatures`。
该测试按 I70.2 的相同输入在 Rust 中核对 30 份正确签名和 90 次拒绝。
编译失败、未运行这项测试或断言失败均终止检查。

[公开样本](../tests/vectors/transfer-signatures.txt)来自 OpenSSL 3.5.9，
长度 1,319,304 字节，SHA-256 为
`5eb30e6de88f06f2c213447d88d7195ebf0076679d298e5a999c958e6e0d49fe`。
按[导入记录](../tests/vectors/transfer-signatures.md)逐行检查 15 个参数集的顺序、
每行五列、单个 ASCII 空格、末尾 LF、小写十六进制和各自字节数。
每行两组公钥和签名，要求两把公钥不同。签名最大 49,856 字节。

按 [RFC 9881 §§2、4](https://www.rfc-editor.org/rfc/rfc9881.html#section-4)
和 [RFC 9909 §§3、5](https://www.rfc-editor.org/rfc/rfc9909.html#section-5)
独立构造 DER SubjectPublicKeyInfo。沿用第 069 章的勘误处理。算法标识符只含
`2.16.840.1.101.3.4.3` 下面的一个 OID，按行依次使用末段 17 到 31。
BIT STRING 的第一个内容字节是零，表示没有未用位，随后原样放入裸公钥。
以公钥长度 n 计，BIT STRING 内容长 n + 1。ML-DSA 的两处长度都用
`82` 加两个大端字节，外层内容长 n + 18，完整前缀 22 字节。SLH-DSA 的两处
长度都只占一字节，外层内容长 n + 16，完整前缀 18 字节。最长 DER 为
2,592 + 22 = 2,614 字节。

使用与 `cargo xtask transfer emit` 相同的 [114 字节正文](039-transaction.md)。
原始金额为 1250，账户序号为 7。单独传入 9 字节 ASCII 上下文 `QGX/TX/v1`。
由提供程序编码纯模式前缀，调用方不在正文前拼接上下文，也不提前计算摘要。

## I70.2　逐份导入、导出和验签

1. 对每把公钥执行 [`openssl pkey`](https://docs.openssl.org/3.5/man1/openssl-pkey/)
   的 `-pubin -inform DER -in pk.der -pubout -outform DER`。要求退出码为 0，
   标准错误为空，标准输出与完整 DER 逐字节一致。
2. 用原公钥、原文、原上下文和同组签名执行下方的
   [`openssl pkeyutl`](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) 命令。
   要求退出码为 0，标准输出是 `Signature Verified Successfully` 加 LF，标准错误为空。
3. 保持签名不变，分别单独替换一项。第一次换成同一行的另一把公钥，
   第二次把原文偏移 98 的最低位取反，金额变成 1251，第三次把上下文换成
   同长度的 `QGX/TX/v2`。每次都要求退出码为 1，标准输出是
   `Signature Verification Failure` 加 LF。标准错误只能为空或只含本参数集
   `EVP_DigestVerify` 的单行 `provider signature failure` 诊断。

```sh
openssl pkeyutl -verify -rawin -pubin -inkey pk.der -keyform DER \
  -pkeyopt context-string:QGX/TX/v1 -in body.bin -sigfile sig.bin
```

## I70.3　运行条件和判定范围

使用受信任的 OpenSSL 3.5 或更高版本、支持全部 15 个参数集的提供程序和静止的本地
工作树。`OPENSSL_DIR` 指定安装前缀时调用其中的 `bin/openssl`，否则从 PATH 查找。
先运行 `openssl version`，版本行最多 512 字节。临时目录只保存公开数据和命令输出，
每次读取标准输出及标准错误均以上限加一字节为界。标准输出按版本行、DER 或固定
验签文本限定长度，标准错误上限 2,048 字节。宿主负责限制外部进程时间和磁盘空间。
命令启动、读写、退出状态、诊断或输出有任何异常均报错。全部完成后才报告
30 次公钥往返、30 次验签成功和 90 次预期拒绝。

运行 `cargo test --manifest-path xtask/Cargo.toml --frozen signature_interop::tests`
可离线检查样本解析、DER 长度、金额变化和进程结果分类，无需安装 OpenSSL。
样本和外部复核工具同源。此次复核只说明这些公开输入在两条验签路径上的结果。
公钥归属、授权和防重放分别见 [040](040-verification-keys.md) 和
[042](042-verified-transfer.md)。本检查不证明密钥身份、签名方的随机源质量或生产安全性。
