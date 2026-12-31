# Chapter 096　用 OpenSSL 逐笔复核换钥前后的三张验签回执

## I96.1　输入和边界

从仓库根目录运行 `cargo xtask transfer receipts`。[宿主复核程序](../xtask/src/receipt_interop.rs)
只读取固定的公开合成样本，全部中间值均非敏感。沿用
[第 070 章](070-signature-interop.md)的纯 ML-DSA-65、SPKI、标准和勘误，
[第 074 章](074-transfer-corpus.md)的交易正文及独立上下文，
[第 090 章](090-verifier-checkpoint.md)的 QGV1 布局和
[第 093 章](093-verifier-receipt.md)的 QGR1 定义。命令不收来路公钥、业务文件或外部回执。
遵循 [ADR 0003](../docs/adr/0003-rust-verification.md) 与
[ADR 0006](../docs/adr/0006-offline-and-transport.md)，不引入库依赖、秘密处理或公开接口。

先校验向量清单，精确执行 `tests::rotated_ledger::three_commits_across_rotation`。
按 [第 028 章](028-reference-replay.md) 区分编译失败、运行失败与没有执行指定测试。
然后按 I70 和 H74 各自的固定长度和列规则读取以下文件。

- [签名样本](../tests/vectors/transfer-signatures.md)，1,319,304 字节，SHA-256 为
  `5eb30e6de88f06f2c213447d88d7195ebf0076679d298e5a999c958e6e0d49fe`。
  第 2 行第 2、3 列提供 A 的 1,952 字节裸公钥和首笔签名。
- [多笔交易样本](../tests/vectors/transfer-history.md)，51,934 字节，SHA-256 为
  `110dcf39cd386b7798e3eab6e21e87c58ae66acd40cf7dde9d3f0829eba617c1`。
  第 1 行提供 C 的 SPKI，第 2 至 4 行提供三笔正文及 C 的三份签名。

## I96.2　先验签，再核对精确字节

1. 按 I70 为 A 包装 SPKI，使用 OpenSSL 独立核对 A、C 两份 1,974 字节 DER 的
   SHA3-256 与 [P71.3](071-pinned-verifier.md)、H74 的预置值。另算 A **裸公钥**
   摘要，退役记录的 32 字节必须为
   `962fd8e5ea779b909f19fa03a4bffbc6094f207597ecddc66d79becbe5caa777`。
2. 对首笔正文分别使用 A、C 的签名，再取第二、三笔正文和 C 的签名。每次
   `openssl pkeyutl -verify` 输入 114 字节正文、3,309 字节签名与独立的
   `QGX/TX/v1`。四次须成功。每次仅换为另一把公钥再验，四次均须明确拒绝。
   工具故障不能计入拒绝。首笔的两个签名都有效，归档只选 A 的原始签名。
3. 身份 `node-A`。按下表独立构造四个 QGV1。首次受理用 A，窗口 [10,30)。
   时刻 20 换入 C，窗口 [20,40)，退役 A。最后撤销 C，只核对最新 QGV1 摘要。
   表中首三行分别按 [第 094 章](094-rotated-ledger.md) 的顺序计算 QGR1。
4. 每个内部摘要独立调用 `openssl dgst -sha3-256 -binary`，与冻结的 32 字节期望比较。
   外层散列输入为 `QGR1` 加快照、正文和签名三个原始摘要，合计 100 字节。
   散列结果也须一致。期望值由手工拼接和 OpenSSL 3.5.9 取得，未调用 Rust 核心。

| 时刻 | 修订号、代次 | 状态、长度 | QGR1（末行为 QGV1 摘要） |
| ---: | --- | --- | --- |
| 14 | 7、4 | 允许，95 | `08a76d506bb59ea439d06b3f4f2df3b34b117d808254bec1ad1859b9cf30e606` |
| 21 | 8、5 | 允许，127 | `7b670f882d277edfc9ecd8e5bc0eecf8c3bc25fd7ca26ef533a7d9a1cfa4bf80` |
| 22 | 8、5 | 允许，127 | `52ae2088e86fab57cfe36bf6d675ceeb29d57f887173fcd425c2e756b3ab131d` |
| 23 | 9、5 | 撤销，127 | `416ba943009c0ca553bf89f603e270bc3820fb1cb1c73073364ed45803c11195` |

## I96.3　复核与失败

首笔的手工复核见 V93.4。以下只用公开文件和 OpenSSL 独立拼出 C 的两笔受理和撤销。
退役项从原始列计算，快照内的修订号、代次、起止时刻和观测时刻均按大端 u64。

```sh
set -eo pipefail
qg_receipt_hash() { xxd -r -p | openssl dgst -sha3-256 -binary | xxd -p -c 32; }
file=tests/vectors/transfer-history.txt
pin=$(head -n 1 "$file" | qg_receipt_hash)
retired=$(awk 'NR==2 {print $2}' tests/vectors/transfer-signatures.txt | qg_receipt_hash)
for row in 3 4 5; do
  rev=8
  state=00
  if [ "$row" = 5 ]; then rev=9; state=02; fi
  tick=$(printf '%02x' "$((18 + row))")
  header=514756310609000000000000000${rev}000000000000000500000000000000140000000000000028
  tail=6e6f64652d415147582f54582f7631${state}00000000000000${tick}01
  snap=$(printf '%s%s%s%s' "$header" "$pin" "$tail" "$retired" | qg_receipt_hash)
  if [ "$row" = 5 ]; then printf '%s\n' "$snap"; break; fi
  body=$(awk -v n="$row" 'NR==n {print $2}' "$file" | qg_receipt_hash)
  sig=$(awk -v n="$row" 'NR==n {print $3}' "$file" | qg_receipt_hash)
  printf '51475231%s%s%s' "$snap" "$body" "$sig" | qg_receipt_hash
done
```

沿用 I70 的受信工具、临时文件、进程输出上限及诊断规则。每次成功执行包含
一次版本探测、八次验签和十六次散列，串行运行。只接受精确输出，散列最多读
33 字节。任一失败均返回非零，不写成功报告。写报告本身失败可能留下部分输出。
宿主负责运行时间和磁盘预算。使用以下命令检查布局、错序和摘要不符，再运行实际进程。

```sh
cargo test --manifest-path xtask/Cargo.toml --frozen signature_interop::receipts::tests
cargo xtask transfer receipts
```

样本及复核工具同源，宿主编码与 Rust 核心分离。由宿主提供原始时钟、历史策略和受信摘要，
OpenSSL 不裁定其真实性、唯一性、时效或交易是否入账。验收断言及期望值与实现分开评审。
