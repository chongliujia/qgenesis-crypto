# Chapter 093　把一次验签留在当时的公钥登记里

## V93.1　用途与前提

[内部实现](../src/verification/registry/receipt.rs)沿用 [K40](040-verification-keys.md)、
[P71](071-pinned-verifier.md)、[V89](089-verifier-registry.md) 和
[V90](090-verifier-checkpoint.md) 的标准、算法、纯模式、编码和错误。仅处理非敏感
公开输入和中间量。[ADR 0002](../docs/adr/0002-internal-modules.md) 的可见性、
[0004](../docs/adr/0004-secret-handling.md) 和 [0006](../docs/adr/0006-offline-and-transport.md)
的边界保持不变。没有新的密码原语或外部接口。

宿主在受理请求时独立选择可信的身份、用途、公钥、策略和时间。验签结果只说明该次
输入在这份登记下通过检查。归档时须在业务提交处另外保护每条记录的摘要、顺序、数量、
对应配置以及最新版本。接收方不能从待查文件自行决定这些值。公钥登记的最高观测时刻
代表接收方检查的时间，无法据此推断签名生成时间。后续撤销对历史交易的业务影响由
应用裁定。历史回查绝不恢复实时受理权限。

## V93.2　记录一次成功的检查

`Verifier::verify_recorded(now, purpose, message, signature)` 先按 K40 观察可信时间，
倒退返回 `Verification(ClockRollback)`。限制正文为 0–1,048,576 字节，签名至多
49,856 字节（覆盖 S18 的最大签名），超过任一上限返回 `Limit`。这是单条归档的
本地预算，不改变原有验签接口。随后按 V89.3 在同一时刻完成用途、状态、有效期、
算法要求的精确长度与签名核对，错误包在 `Verification` 中。失败不发回执，仍需
保存已推进的最高时间。验签输入始终为原文和原用途。

成功的 `Recorded` 独占借用登记，借用原文和签名，提供 `message()`、`snapshot()`
及 `seal()`。[T103](103-attached-signature.md)增加 `signature()`，
直接借出这次验签的原始签名，不改变时间、预算、验签或回执格式。
快照取自验签成功后的那次观察。令 H 为 [S01](005-sha3-shake.md)
的 SHA3-256，摘要定义如下，三段内部摘要均为原始 32 字节。

```text
H(51 47 52 31 || H(QGV1) || H(message) || H(signature))
```

前四字节是 ASCII QGR1，外层输入固定 100 字节。QGV1 包括完整配置绑定、状态、
时刻和退役记录。每条最多多做四次散列，快照至多 846 字节，额外存储与正文长度无关。
结果不表示已经入账。宿主须保存相应原始字节，摘要没有认证来源或防止回滚的能力。

## V93.3　只读复核

`receipt::recheck(config, snapshot, trusted_receipt, message, signature)` 使用该条目
独立选定的历史登记和受信 QGR1 摘要，不能替代 V90 对**最新**登记的恢复。

1. 先查正文、签名预算，再查快照长度 82–846，越界返回 `Snapshot(Length)`。
2. 按上式重新计算，不符返回 `Seal`。匹配后，内层快照摘要才可用于这一次局部恢复。
3. 调用 V90 完整验证配置、DER 和快照结构，失败包在 `Snapshot`。在局部登记的
   最高观测时刻按配置用途重新验签一次，失败包在 `Verification`。局部登记不交付。
4. 只返回借用原文的 `Historical`，仅提供 `message()`。不能转换成 `Recorded` 或
   `Verified`。不访问、替换或回拨实时登记。资源上限为一次 QGR1 计算、一次 V90
   恢复和一次同参数验签。可信记录缺失或业务顺序不明时宿主须拒绝恢复。

## V93.4　独立答案与反例

[验收用例](../tests/internal/verifier_receipt.rs)取 [P71.3](071-pinned-verifier.md)
的 A 钥与 [F01](039-transaction.md) 正文，ML-DSA-65，身份 `node-A`，
用途 `QGX/TX/v1`，修订号 7，第 4 代，有效期 [10, 30)，允许，时刻 14，退役数 0。
冻结文件及 SHA-256 见[签名](../tests/vectors/transfer-signatures.md)和
[交易](../tests/vectors/transfer-history.md)。按 V90 表独立拼出快照，用 OpenSSL
3.5.9 计算，以下各行仅改指定字段，并为反例提供对应的独立摘要。

| 输入 | QGR1 | 复核 |
| --- | --- | --- |
| 原样 | `08a76d506bb59ea439d06b3f4f2df3b34b117d808254bec1ad1859b9cf30e606` | 通过 |
| 时刻 9 | `35820617de25df1aadf36d4631cd558e18a428052ff02ae4ac7d1b8aa03c3215` | 未生效 |
| 时刻 30 | `5613ad5e95099249eae90058aa6ce06338c16127b0e7ac272821867f7d9a864d` | 到期 |
| 状态 1 | `0b23d511e2b787cfe9d6019d9e2ce97b2d3ab6af1e58fc36ac09486ea288e735` | 暂停 |
| 状态 2 | `ad0ff385ebe2fd24cadbf81cf96b0d82f37745317a90da2b97d06636de7078c6` | 撤销 |
| 换用交易库 first 的 C 签名 | `d29321b8d8add83d8ea4f52ae5b1aa773eb5c96d8510cdacc44437ec3249c1a6` | 签名不符 |

```sh
set -eo pipefail
digest() { xxd -r -p | openssl dgst -sha3-256 -binary | xxd -p -c 32; }
header=51475631060900000000000000070000000000000004000000000000000a000000000000001e
pin=f72c01cc46363f5b00ec540d9497505b0ec14e0c128a9bb3fb0457ffc060b24b
fields=6e6f64652d415147582f54582f763100000000000000000e00
qgv=$(printf '%s%s%s' "$header" "$pin" "$fields" | digest)
body=$(awk 'NR==2 {print $2}' tests/vectors/transfer-history.txt | digest)
sig=$(awk 'NR==2 {print $3}' tests/vectors/transfer-signatures.txt | digest)
printf '51475231%s%s%s' "$qgv" "$body" "$sig" | digest
```

把上述指纹换成 P71.3 的 SLH-DSA-SHAKE-128s A 钥指纹，签名换为同一文件第 10 行
第三列，其他字段不变。期望 QGR1 为
`e99d13610602d8065f755392ce57bcb3c57a6bb6ea89bea7cbf5c701892babe1`。

运行 `cargo test --frozen --lib verification::registry::receipt::tests` 及优化构建。
使用第二类纯签名、超限、截断和错配反例。编译探针须区分历史与实时类型，阻止在使用
结果期间改动登记、原文或签名。按 [ADR 0003](../docs/adr/0003-rust-verification.md)
单独评审规格、期望摘要、断言及必需清单。
