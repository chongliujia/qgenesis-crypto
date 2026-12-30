# ML-KEM 的 30 份 NIST 封装公钥检查样本

核对 [019 E01–E04](../../specs/019-mlkem-public-key.md) 和
[021 K21.2](../../specs/021-mlkem-encapsulation.md)。标准版本、勘误与模数检查
遵循这两份规格的 FIPS 203 口径。输入为非敏感的公开裸公钥。期望值只判定编码
是否通过封装公钥检查，不证明来源、身份、密钥生成、封装或解封装的正确性。

## 来源和摘要

取自 NIST [ACVP-Server 的 ML-KEM-encapDecap-FIPS203](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203)，
修订 `c719d09ba78c58c8a2083f0967c23fafb2e088bc`。两份 JSON 的 vsId 均为 42，
algorithm 为 ML-KEM，mode 为 encapDecap，revision 为 FIPS203。

| 文件 | 原始字节数 | SHA-256 |
| --- | ---: | --- |
| [prompt.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/prompt.json) | 624189 | `ace9bd00814c71c9b1043438533c28c81f57b880d795ff1ab0d0b5a5edc2f29d` |
| [expectedResults.json](https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-encapDecap-FIPS203/expectedResults.json) | 190940 | `47709884b4d8b462f5fa7de8b5f88a06b9a774e223c55f32c004351c65fcf122` |
| [mlkem-check.txt](mlkem-check.txt) | 71565 | `bfb7dd14915ce565016d413bba931c6e9b244d96b3f10827f4a3cb933faaf6e3` |

## 选取与验收

只取 `testType=VAL` 且 `function=encapsulationKeyCheck` 的全部组。以
`(tgId, tcId)` 唯一匹配 prompt 中的 ek 与 expectedResults 中的 testPassed。
每组恰好十行，以下编号均包含两端。表中以外的组不导入。

| 参数集 | tgId | tcId | 返回 true 的 tcId | ek 字节 |
| --- | ---: | --- | --- | ---: |
| ML-KEM-512 | 8 | 116–125 | 116、118、122、123、125 | 800 |
| ML-KEM-768 | 10 | 136–145 | 139、142、143、144、145 | 1184 |
| ML-KEM-1024 | 12 | 156–165 | 158、160、161、163、164 | 1568 |

按组号、用例号升序输出，五列依次为参数集数字后缀、tgId、tcId、布尔值
`true` 或 `false`、完整 ek 的小写十六进制。十进制整数无前导零，列间一个
ASCII 空格，每行以 LF 结束。仅转换文本格式，禁止让被测库生成期望值。

[离线测试](../internal/mlkem_acvp.rs)按表核对组号、顺序、判定和字节数。
同一组的十份输入等长，要分别检查裸公钥解码和封装前公开准备的结果。
两者都必须对每份有效公钥返回 Some，对每份无效公钥返回 None。
测试逐行解码，单份裸公钥数组最多 1568 字节，不使用网络、外部工具或真实密钥。
另由[摘要清单](SHA256SUMS)检查整份文件。输入、断言与实现需分开评审。

```sh
cargo test --frozen --lib poly::mlkem::key::acvp::encapsulation_key_checks
cargo test --frozen --release --lib poly::mlkem::key::acvp::encapsulation_key_checks
```
