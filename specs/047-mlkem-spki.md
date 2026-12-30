# Chapter 047　ML-KEM 公钥的 DER 导入与导出

依据 [RFC 9935 第 3、4 节](https://www.rfc-editor.org/rfc/rfc9935.html#section-3)
和 [FIPS 203 §7.2 的公钥检查](019-mlkem-public-key.md)。
[私有实现](../src/poly/mlkem/spki.rs)只接收完整的 DER SubjectPublicKeyInfo（SPKI），
只处理公开的非敏感封装公钥和中间值。调用方预先指定参数集。无 PEM、证书链、密钥用途
扩展、私钥格式或任意 ASN.1 解析支持。见 [ADR 0002](../docs/adr/0002-internal-modules.md)
及 [0004](../docs/adr/0004-secret-handling.md)。

## P47.1　唯一编码

ML-KEM 的算法标识为 2.16.840.1.101.3.4.4.x。参数字段必须省略，不能用 NULL 占位。
BIT STRING 在未用位数 00 后直接携带裸 ek，不再套 OCTET STRING。设 L 是
[046](046-mlkem-sizes.md) 的 ek 字节数，外层 SEQUENCE 的内容长 L+18，
BIT STRING 的内容长 L+1。两者在三种参数集上均使用 82 和两个大端长度字节。

```text
30 82 <L+18>  30 0b 06 09 60 86 48 01 65 03 04 04 <x>  03 82 <L+1> 00  <ek>
```

| 参数集 | x | L+18 | L+1 | 整份 SPKI |
| --- | --- | --- | --- | ---: |
| 512 | 01 | 03 32 | 03 21 | 822 |
| 768 | 02 | 04 b2 | 04 a1 | 1206 |
| 1024 | 03 | 06 32 | 06 21 | 1590 |

## P47.2　输入、输出与资源

- `MlKem::prepare_spki(input)` 首先核对总长和固定 22 字节前缀，拒绝非最短编码、
  未知或不符的标识、额外参数、未用位数非零、截断或尾随数据。长度只由可信参数表计算，
  不用外来长度分配或切片。对其余字节调用 [K21.2](021-mlkem-encapsulation.md) 的
  `prepare_encapsulation`，包含逐项模数检查。返回借用原始裸公钥的 `PreparedKey`，
  摘要 H(ek) 只覆盖裸公钥。任何输入错误返回 None，禁止改用裸格式重试。
- [`PreparedKey::encode_spki(out)`](../src/poly/mlkem/exchange.rs) 要求输出精确等长。所有可能失败的检查和裸公钥
  重编码完成后才写入前缀。成功返回 Some(())，任何失败保留调用方每个字节并返回 None。
  只导出已核验的公钥。使用原有 E04 的 1536 字节行暂存，不额外暂存整份 DER。
- 新增的固定前缀 22 字节，所有计算的长度最大 1590。无堆、递归、系统时间和 I/O。
  此处不判断密钥来源或接收者身份。应用另行核对可信身份及授权用途。

## P47.3　独立验收

使用 [OpenSSL 3.5.9 的三份公开样本和逐字节前缀](../tests/vectors/mlkem-exchange.md)，
向量 SHA-256 为 `071f57dd79915e4f3afeafe5c61207a6f7e752846884cdaf1414f727ee2ee5e1`。
[核心测试](../tests/internal/mlkem_spki.rs)分别核对完整导出、导入后的裸公钥摘要、错配参数、
前缀改动、长度边界、非规范系数与不变输出。输入与期望不得从被测编码器导出。
运行 `cargo test --frozen --lib poly::mlkem::spki::tests` 和优化版本。
