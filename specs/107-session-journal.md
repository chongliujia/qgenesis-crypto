# Chapter 107　从已确认的签名批次恢复交易会话

## H107.1　受信选择和保存内容

[会话测试](../tests/internal/transfer_history/session/journal.rs)沿用
[H106](106-transfer-session.md) 的两批公开样本、固定登记和可信时刻 14。
所有输入、中间量和结果均为非敏感测试数据。遵循 [ADR 0002](../docs/adr/0002-internal-modules.md)、
[0003](../docs/adr/0003-rust-verification.md)、[0004](../docs/adr/0004-secret-handling.md)
和 [0006](../docs/adr/0006-offline-and-transport.md)。只在测试中使用内存，不改变库接口。

宿主须独立保护唯一最新的 38 字节选择记录。前六字节依次为 ASCII `QGB1`、
一字节编号及其八位反码。接下来 32 字节是下表指定内容的 SHA3-256。
只接受三份完整的冻结值。校验失败返回 `head`，缺失时不能当作编号 0。
如同 [H98](098-ledger-coordinator.md)，若选择和数据可一起回退，摘要无法证明新鲜性。

| 编号 | 前六字节 | 摘要覆盖的内容 | 数据文件字节数 | 恢复的付款余额、收款余额、下一序号 |
| ---: | --- | --- | ---: | --- |
| 0 | `5147423100ff` | 前六字节 | 0，无文件 | 2000、300、7 |
| 1 | `5147423101fe` | 前六字节、登记快照、A | 6955 | 500、1800、9 |
| 2 | `5147423102fd` | 前六字节、登记快照、A、B | 17236 | 0、2300、10 |

非空数据的偏移 6..101 是 [V90](090-verifier-checkpoint.md) 的 95 字节 QGV1。
身份 `node-A`、用途 `QGX/TX/v1`、修订号 7、第 4 代、窗口 [10, 30)，
时刻 14 允许验签，没有退役公钥。偏移 101..6955 是 A，6955..17236 是 B（仅编号 2）。
每段保存实际验过的 [T73](073-signed-stream.md) 帧，包含长度头、正文和签名。
B 重复交付序号 7 和 8，这两帧也须完整保留，以便恢复时重现原始回执。

## H107.2　恢复和交付

1. 只恢复受信选择指定的数据。长度错误、前缀不符或摘要错误返回 `record`。
   编号 0 只接受空输入，建立初始会话。其余编号使用独立配置、下表快照摘要和实际存储的
   快照调用 `Verifier::restore`，失败返回 `checkpoint`。不从数据文件自行选择编号或登记。
2. 用恢复的登记从初始余额开始，依次将实际保存的 A、B 交给 H106 的 `Session::receive`。
   每一帧都按 [T103](103-attached-signature.md) 重新验签，按 [H75](075-transfer-history.md)
   核对历史回执和实时状态。再查输入已用尽、最后批次正确、登记快照逐字节相同。
   任一失败即丢弃局部结果，不交出部分余额，不改试其他编号。
3. 继续使用同一登记。每次只接受恰好 6854 字节的 A 或 10281 字节的 B，
   短缺和尾随都报 `length`。空会话只可提交 A，A 后可提交 B，成功返回 `true`。
   最近一批可重送，重新验签和核对重复回执后返回 `false`，保留原始记录。
   跳过 A 或从 B 退回 A 均报 `batch order`。帧、签名、业务及顺序错误沿用 H106，
   失败不更改上次提交的批次、数据及账本。此处只允许固定时刻，不能据此回退动态时钟。

恢复最多验五帧，单次交付最多验三帧，每次只使用 H106 的一套工作区。
测试在长度检查后才复制记录，已提交记录和下一份候选各最多 17236 字节，
不含调用方输入、冻结样本、验签栈及分配器开销。持久化、互斥和受信选择更新由宿主负责。

## H107.3　独立验收

从[冻结文件](../tests/vectors/transfer-history.md)首行计算 DER 指纹，
手工拼接 V90 各字段及第 2、3、2、4、3 行的公开帧。文件 SHA-256 为
`110dcf39cd386b7798e3eab6e21e87c58ae66acd40cf7dde9d3f0829eba617c1`。
在 Bash 或 Zsh 中用 OpenSSL 3.5.9 和 4.1.0 独立复核。

| 输入 | 字节数 | SHA3-256 |
| --- | ---: | --- |
| QGV1 | 95 | `aa26f7651e145dece46e7e196872d426758fd363a0afede9c1a1ddd9ec0b2854` |
| 0 | 6 | `e21625dd5201e7c964e916370da2b4cfce4da9cbdbfdc58f95bfc3009dace5df` |
| 1 | 6955 | `66e375cc0bfbcc87661b8b45994acc44693688f99259a64b2ae879f14e093c5a` |
| 2 | 17236 | `90a50313240c3a34ef41c11c4fa17da4d2c99b2d9d0edb12b27a2c26aeb4eac9` |

```sh
set -eo pipefail
openssl version
hex_digest() { xxd -r -p | openssl dgst -sha3-256 -binary | xxd -p -c 32; }
file=tests/vectors/transfer-history.txt
openssl dgst -sha256 "$file"
pin=$(head -n 1 "$file" | hex_digest)
header=51475631060900000000000000070000000000000004000000000000000a000000000000001e
fields=6e6f64652d415147582f54582f763100000000000000000e00
snapshot=$header$pin$fields
a=$(awk 'NR==2 || NR==3 {printf "00000d5f%s%s", $2, $3}' "$file")
b=$(awk 'NR>=2 && NR<=4 {f[NR]="00000d5f" $2 $3} END {print f[2] f[4] f[3]}' "$file")
for data in "$snapshot" 5147423100ff "5147423101fe$snapshot$a" "5147423102fd$snapshot$a$b"
do
  printf '%s' "$data" | xxd -r -p | wc -c
  printf '%s' "$data" | hex_digest
done
```

在原生和 WASI 测试选择损坏、错配、截断、尾随、登记不符、签名失败、历史冲突、
合法签名错位以及丢失回执后重送。规格、独立摘要、断言和必需清单须与实现分开评审。

```sh
cargo test --frozen --lib tests::transfer_history_cases::session::journal::
cargo test --frozen --release --lib tests::transfer_history_cases::session::journal::
```
