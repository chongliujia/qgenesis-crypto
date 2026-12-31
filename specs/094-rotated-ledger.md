# Chapter 094　换钥前后的三笔交易如何同账恢复

## H94.1　输入与信任边界

[库内测试](../tests/internal/rotated_ledger.rs)沿用 [F42](042-verified-transfer.md) 的
账户绑定、[H75](075-transfer-history.md) 的三槽合成账本、[V89](089-verifier-registry.md)
的登记、[V90](090-verifier-checkpoint.md) 的快照和 [V93](093-verifier-receipt.md)
的验签回执。算法、标准版本和勘误沿用这些规格。输入、中间值和结果均为公开样本。
遵循 [ADR 0002](../docs/adr/0002-internal-modules.md)、[0004](../docs/adr/0004-secret-handling.md)
和 [0006](../docs/adr/0006-offline-and-transport.md)。账户、存档和恢复仅在测试编译，
不改变公开接口或普通核心构建。

固定身份 `node-A`，用途 `QGX/TX/v1`，纯 ML-DSA-65。两把公钥源于不同的测试身份。
本例由宿主预置两次授权，将两把公钥按下面的时间顺序绑定到**同一个合成付款账户**。
签名没有覆盖管理指令、验签时刻、余额或本地身份。测试不推断实际签名者之间的关系。

| 公钥 | 公开材料 | 修订号 | 代次 | 有效期 |
| --- | --- | ---: | ---: | --- |
| A | [交易签名文件](../tests/vectors/transfer-signatures.md)第 2 行第 2、3 列，DER 指纹见 [P71.3](071-pinned-verifier.md) | 7 | 4 | [10, 30) |
| C | [历史样本文件](../tests/vectors/transfer-history.md)的第 1 行 DER、独立指纹及第 2 至 5 行的正文和签名 | 8 | 5 | [20, 40) |

两份文件按表中顺序的 SHA-256 为
`5eb30e6de88f06f2c213447d88d7195ebf0076679d298e5a999c958e6e0d49fe` 和
`110dcf39cd386b7798e3eab6e21e87c58ae66acd40cf7dde9d3f0829eba617c1`。

## H94.2　实时受理

每次交付先执行 V93.2，再将返回的原文交给 H75.1。只有 `Applied` 可以追加记录。
`Duplicate` 只取原账务回执，禁止用新签名替换当时的存档。失败保留余额、序号和全部回执，
最高观测时间仍按 V89 推进。余额之和保持 2300。每次首次入账只消耗一个序号。

| 时刻 | 事件 | 结果 | 付款、收款、下一序号 |
| ---: | --- | --- | --- |
| 14 | A 签 first，序号 7，金额 1250 | 首次入账 | 750, 1550, 8 |
| 20 | 换为 C，A 退役 | 修订 8 | 750, 1550, 8 |
| 21 | C 签 second，序号 8，金额 250 | 首次入账 | 500, 1800, 9 |
| 22 | C 签 third，序号 9，金额 500 | 首次入账 | 0, 2300, 10 |
| 23 | 撤销 C | 修订 9 | 0, 2300, 10 |

另在换钥后重交 A 的 first 签名，即使仍在 A 的有效期内，也必须在回执查询之前按
C 验签并失败。C 重签的 first 只能取得第一行回执。C 签名的同序号 1251 则为
`Conflict`。撤销后 C 无权重试，时间回退同样不得取回执。

## H94.3　历史恢复

存档只连接三条首次入账记录。每条依次为当时的 QGV1 快照、114 字节原文、3309 字节
签名，无其他前缀或尾随。首条快照 95 字节，后两条各 127 字节，增加的是 A 的裸公钥
SHA3-256。首条记录 3518 字节，后两条各 3550 字节。两笔和三笔版本分别为 7068
及 10618 字节。宿主根据独立记录指定版本，禁止根据输入长度自动选择较早版本。
候选存档不携带受信配置或期望摘要。

先按位置取得当时的可信登记配置和下表的 QGR1。用 [V97](097-receipt-archive.md)
检查版本规定的精确长度，不符返回 `Length`。核对全部回执摘要后逐条复核签名，
条目失败保留 V93 的错误。全批通过才把返回的原文依次交给局部空账本，
按 H75.1 拒绝账务错误和任何 `Duplicate`。每条都为 `Applied`
才交付完整重建的账本。中途失败不交付部分账本。最多复核三次，输入借用原切片。
实时受理的存档缓冲区只在测试中分配，上述流程不回写当前公钥状态或时钟。

时刻 23 的撤销只影响本例后续受理。历史回查不取消旧入账，也不能重新启用已经退役或
撤销的公钥。历史配置、最新笔数、有序摘要、当前登记和可信时间需由宿主独立保护。
若可同时替换存档和受信清单，则无法排除整份回滚。内存测试不保证并发或掉电持久性。

## H94.4　独立答案与验收

按 V90.2 手工拼快照，A 裸公钥摘要取 P71.3。使用 OpenSSL 3.5.9 按 V93.2
逐条计算。下列结果不由待测代码产生。

| 记录 | QGR1 摘要 |
| --- | --- |
| first | `08a76d506bb59ea439d06b3f4f2df3b34b117d808254bec1ad1859b9cf30e606` |
| second | `7b670f882d277edfc9ecd8e5bc0eecf8c3bc25fd7ca26ef533a7d9a1cfa4bf80` |
| third | `52ae2088e86fab57cfe36bf6d675ceeb29d57f887173fcd425c2e756b3ab131d` |

```sh
set -eo pipefail
corpus=tests/vectors/transfer-history.txt
signatures=tests/vectors/transfer-signatures.txt
first=51475631060900000000000000070000000000000004000000000000000a000000000000001e
first=${first}f72c01cc46363f5b00ec540d9497505b0ec14e0c128a9bb3fb0457ffc060b24b
next=5147563106090000000000000008000000000000000500000000000000140000000000000028
next=${next}bf56604e0b7beb4a69660982f458dcc0820de8b0f66546296b258bbb7e3b435d
labels=6e6f64652d415147582f54582f7631
retired=962fd8e5ea779b909f19fa03a4bffbc6094f207597ecddc66d79becbe5caa777
digest() { xxd -r -p | openssl dgst -sha3-256 -binary | xxd -p -c 32; }
archive=
for index in 2 3 4
do
  body=$(awk -v n="$index" 'NR==n {print $2}' "$corpus")
  if [ "$index" = 2 ]; then
    sig=$(awk 'NR==2 {print $3}' "$signatures")
    record=${first}${labels}00000000000000000e00
  else
    sig=$(awk -v n="$index" 'NR==n {print $3}' "$corpus")
    when=$(printf '%016x' "$((index + 18))")
    record=${next}${labels}00${when}01${retired}
  fi
  archive=${archive}${record}${body}${sig}
  q=$(printf '%s' "$record" | digest)
  m=$(printf '%s' "$body" | digest)
  s=$(printf '%s' "$sig" | digest)
  printf '51475231%s%s%s' "$q" "$m" "$s" | digest
done
printf '%s' "$archive" | xxd -r -p | wc -c
printf '%s' "$archive" | digest
```

最后两行应为 `10618` 和 `d19499867ccf821a7634002d4f62d8e1173730c3caebed97c1fd967295f6ebbd`。
整份摘要只作离线比较。按位置核对三条回执，覆盖所有截断长度、尾随数据、快照和正文
及签名的局部改动、换序与重复。另把对应摘要一并换序或重复，验证业务规则仍拒绝
跳号和重复提交。运行 `cargo test --frozen --lib tests::rotated_ledger` 和优化构建。
按 [ADR 0003](../docs/adr/0003-rust-verification.md) 分开评审实现、期望值、断言和必需清单。
