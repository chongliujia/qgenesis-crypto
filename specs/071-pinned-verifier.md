# Chapter 071　用预置摘要核对验签公钥，再换入当前槽

离线文件可以带来一份格式正确、却属于另一人的公钥。应用须从独立可信渠道为
指定身份预置参数集、用途、版本、有效期和完整 SPKI 的 SHA3-256 摘要。文件只提供
待核对的 DER。若从同一个未认证的文件读取公钥和预期摘要，任意替换公钥的发送方
也能重算摘要。预置关系、时间来源和管理指令授权仍由应用保护。

## P71.1　导入

[内部入口](../src/verification/pin.rs)沿用 [069](069-verification-spki.md) 的版本、
勘误与纯模式范围，按 [RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html#section-4)
及 [RFC 9909](https://www.rfc-editor.org/rfc/rfc9909.html#section-5) 解析公钥。
所有输入和中间值均公开、非敏感。按 [ADR 0002](../docs/adr/0002-internal-modules.md)
保持库内可见，无对外接口变化。

1. `KeySlot::from_spki(scheme, purpose, pin, der)` 接受可信的 `Scheme`、用途和
   `Pin { generation: u64, valid: Range<u64>, digest: [u8; 32] }`。按已选的
   `scheme.decode_spki(der)` 严格检查长度、前缀和裸公钥。失败返回 `Error::PublicKey`。
2. 用 [FIPS 202 §6.1](https://csrc.nist.gov/pubs/fips/202/final) 的 SHA3-256
   计算整份原始 DER 的摘要，与预置的 32 字节逐字节核对。不符同样返回 `PublicKey`。
   OID 和 BIT STRING 均在摘要范围内。即使两种算法的裸公钥字节完全相同，
   更换 OID 后也不能沿用原摘要。用途、版本和窗口并不包含在 DER 中。
3. 仅在上述检查通过后把借用的裸公钥、版本、窗口交给
   [K40.1](040-verification-keys.md) 的 `KeySlot::new`。按原顺序检查用途、
   版本、窗口及公钥。成功时槽借用原 DER 内的公钥和独立传入的用途，
   初始状态为允许，观测时间为 0。验签仍按 K40.2 检查时间、用途、签名和原文。

## P71.2　轮换

`slot.rotate_spki(now, expected_generation, pin, der, &mut retired)` 先观察可信
时刻。回退立即返回 `ClockRollback`。即使后续 DER 错误、摘要不符或轮换被拒绝，
也保留已观察的新时刻。用槽内原算法执行 P71.1 的两项公钥检查，随后调用
`rotate_recording`。重复观察同一时刻合法。沿用 K41 和
[A59.2](059-directory-admin.md) 的版本、窗口、同钥和历史检查顺序。

退役历史为调用方持有的 8 项 `Option<[u8; 32]>`，按既有约定记录**裸公钥**
摘要。只有成功时才写入旧钥摘要、换入新钥并恢复允许状态。失败时原公钥、
版本、窗口、用途、状态和退役历史均保留。应用须为同一槽连续提供这份历史，
保护受信配置和时钟，不能借重建槽、清空历史或直接调用裸公钥入口绕过策略。
该接口不验证证书链，不处理秘密，不为历史记录提供持久化或回滚保护。

DER 先验长度至多 2614 字节，过长输入不进入摘要计算。一次轮换最多计算一次
DER 摘要及两次裸公钥摘要（每把至多 2592 字节），历史比较至多 8 项。
无需堆分配、文件、系统时钟或网络。

## P71.3　公开样本与独立复核

使用 [OpenSSL 交易样本](../tests/vectors/transfer-signatures.md) 的第 2、10 行，
A 取第 2 列，B 取第 4 列。原文件 SHA-256 为
`5eb30e6de88f06f2c213447d88d7195ebf0076679d298e5a999c958e6e0d49fe`。
在 OpenSSL 3.5.9 上用 ASN.1 生成器独立封装公钥，经公钥解析、重新导出后计算摘要。
这些期望值的生成不调用本库的 DER 或 SHA-3 实现。

| 参数集 | 公钥 | 完整 DER 的 SHA3-256 |
| --- | --- | --- |
| ML-DSA-65 | A | `f72c01cc46363f5b00ec540d9497505b0ec14e0c128a9bb3fb0457ffc060b24b` |
| ML-DSA-65 | B | `88d7d20227529c88b9658a34e879254a02736a37819b75decffa098f44ac2cdd` |
| SLH-DSA-SHAKE-128s | A | `bc483520c2213e9ad10c84f946b2625d02fc80b1af18969c35a6ebc30e4e3a46` |
| SLH-DSA-SHAKE-128s | B | `4b62023da048a734f1950b53531cf79ed99c0e451987e9da60a805c6ae724247` |

从仓库根目录运行下列命令。第 2 行用 OID 末段 18，第 10 行用 26，
`column` 分别取 2 和 4。最后一条命令另算裸公钥摘要以核对退役记录。

```sh
set -eo pipefail
row=2
column=2
oid=18
keyhex=$(awk -v r="$row" -v c="$column" 'NR==r {print $c;exit}' tests/vectors/transfer-signatures.txt)
printf 'asn1=SEQUENCE:spki\n[spki]\nalgorithm=SEQUENCE:identifier\nkey=FORMAT:HEX,BITSTRING:%s\n[identifier]\noid=OID:2.16.840.1.101.3.4.3.%s\n' "$keyhex" "$oid" |
  openssl asn1parse -genconf - -noout -out - |
  openssl pkey -pubin -inform DER -pubout -outform DER |
  openssl dgst -sha3-256
printf '%s' "$keyhex" | xxd -r -p | openssl dgst -sha3-256
```

[离线测试](../tests/internal/pinned_verifier.rs)用预置摘要核对实际编码，依次以 A、
B 验证同一份交易，检查用途错配、异钥、时钟回退、换回退役钥、历史已满及失败原子性。
另取第 10 行 A，把 OID 末段改成 20 后单独导出并计算摘要，检查同长错算法。
对原始 50 字节 DER 追加一个零字节后直接用 OpenSSL 计算摘要，
验证即使预置摘要匹配也必须拒绝尾随内容。运行
`cargo test --frozen --lib verification::pin::tests` 和对应的 `--release` 版本。
按 [ADR 0003](../docs/adr/0003-rust-verification.md) 分开评审期望值、实现和测试清单。
