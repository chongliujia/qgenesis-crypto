# Chapter 104　逐帧验签，读完第五帧再确认结束

## H104.1　输入和结果

`cargo xtask offline stream` 只接受 [I76](076-stream-interop.md) 的有限五帧合成交易。
复用 [T101](101-offline-transfers.md) 的公开向量及 SHA-256、授权时刻、账户表和成功输出。
按 [T103](103-attached-signature.md) 的 ADR、标准、编码及公开数据边界执行。
新入口位于测试与开发工具中，不开放库接口。输入源可以不可信，公钥、完整 DER 指纹、
身份、用途、修订号、代次、时间、长度、预期顺序和工作预算均须由接收端独立指定。

[读端](../tests/internal/transfer_history/fragmented.rs)使用 `node-A`、修订号 7、代次 4、
有效期 [10,30)、接收和验签时刻 14、`QGX/TX/v1` 和 H74 的预置 ML-DSA-65 公钥。
T101 先收齐整份输入再判长度。H104 的接收过程只缓冲一份载荷，先遇到的故障先报告。
两种方法逐一核对每次验签、对应交易、回执和当前余额。五帧和最终 EOF 都通过时，
才在标准输出打印下面的 ASCII 行及一个 LF。其他情况返回非零，无成功结果。
调用方须检查完整输出和管道各端退出状态，写出故障可能仅送出部分结果。

```text
frames=5 applied=3 duplicates=2 state=[0, 2300, 10]
```

## H104.2　预算和顺序

1. 从本地配置计算 `attached_len(114)`，得到 3,423。每帧先读满 4 字节头。
   与独立的 `00 00 0d 5f` 比较，错误立即返回 `frame`。不足返回 `length`。
   读端不能依照来路声明分配空间或改变参数。
2. 开始一次 T103 接收。每次最多取 1,024 字节且不超过该载荷还缺的字节。
   已到末尾但本帧未满返回 `length`。签名不符返回 `signature`。
   将回执借出的正文送入局部账本，拒绝返回 `account`。
   再比对该位置要求的完整原文与签名、历史回执及当前状态，错配返回 `sequence`。
   释放回执借用后，下一帧复用原工作区。
3. 第五帧通过后，只再请求一个字节。多余即 `length`，正常 EOF 才是 `ok`。
   已处理的局部状态不对外提交。较早帧有错时立即终止，不再读取剩余内容或尝试同步。
   例如首帧头错且末尾多一字节，H104 返回 `frame`，T101 返回 `length`，两者均不成功。
4. 总计最多取 17,136 字节，每次 `Read::read` 均计数。若每次只给一字节，
   仍能容纳 4,096 次中断，最多 17,135 + 1 + 4,096 = 21,232 次。预算耗尽、
   I/O 错误（包括设备主动报告的 UnexpectedEof）、工具异常或意外校验错误须令测试失败。
   读调用可能阻塞，宿主限制时间。实际接收的头、传输缓冲及工作区共 4 + 1,024 + 3,423 =
   4,451 字节，不计冻结对照输入、内建自检、状态、回执、验签栈、标准输入预读或测试程序。
   这些上界不规定 TLS 记录或 TCP 分段长度。

## H104.3　验收

[开发工具](../xtask/src/offline.rs)沿用 T101 的隔离测试构建、完整用例名、退出状态和清单复核。
新增内部 `QG104 stream <结果>` 行，不能与 T101 的判定行互换。
内建用例检查 1、113、114、115 和 1,024 字节片段，首帧和后续错误、
最大中断次数、失败后停止的位置、最终探测故障和有合法签名但错序的交易。
`cargo xtask offline` 和 `cargo xtask verify` 同时核对 T101 原有十份输入、H104 的同十份输入、
两种接收方式对复合错误的区别，以及 D102 和 S100。对外部三种写端及八份异常流，
`cargo xtask transfer-interop` 附加 H104 的真实验签。验收断言、必需清单和命令检查单独评审。

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
cargo test --frozen --lib tests::transfer_history_cases::fragmented::five_frames -- --exact
cargo xtask transfer send | cargo xtask offline stream
cargo xtask offline
```

[本机 TLS 流实验](../docs/labs/secure-channel.md)由外部 OpenSSL 进程处理一次性测试凭据，
服务器标准输出经 FIFO 直接送入本命令。对传输成功的三种输入逐一检查应用结果。
仅完整五帧可通过，缺末字节须报 `length`，末字节变更须报 `signature`。
该实验单独运行，不是离线验证的前提。
