# Chapter 110　接收提前结束时，这一批实际读到了多少字节

## H110.1　计数的含义

沿用 [H106](106-transfer-session.md) 和 [H108](108-durable-session.md) 的两批公开交易、
固定长度、验签登记、临时账本和失败顺序。受信的本地计划规定 A 恰好 6,854 字节，
B 恰好 10,281 字节。输入仍不可信。这里的计数只适用于非敏感测试数据。
遵守 [ADR 0003](../docs/adr/0003-rust-verification.md)、[0004](../docs/adr/0004-secret-handling.md)
和 [0006](../docs/adr/0006-offline-and-transport.md)。不增加库接口或对端协议字段。

[内存接收端](../tests/internal/transfer_history/session.rs)在每批开始时清零计数。
每次成功读取 `n` 字节，只增加 `n`，包括帧头、正文和签名。每次最多读取 4,096 字节，
且不超过本批剩余字节数，因此和不超过 10,281，适合 32 位和 64 位的 `usize`。
[文件模式](../tests/internal/transfer_history/session/durable.rs)直接使用本批已捕获的输入长度，
不再复制消息。恢复时从磁盘读到的字节、批间反馈和内部进程通信均不计入。

只有在本批尚有剩余字节且非空读取请求返回 `Ok(0)` 时才报告提前结束。
`Interrupted` 消耗一次读取额度，计数不变。其他 I/O 错误、用尽额度、超时、日志异常、
验签失败等继续按原有类别处理。库内缓冲可能预读。这项计数仅表示交给当前批次接收器的量，
不能证明发送端写了多少字节、网络交付了多少字节或有多少内容通过了验签。

## H110.2　反馈与兼容性

[宿主命令](../xtask/src/session.rs)启动接收测试时显式设置 `QGENESIS_SESSION_LENGTH=1`。
在这个私有模式下，提前结束的反馈只允许一行 ASCII，由 `QG106 reject length`、批次字母、
已读字节数依次组成。字段之间各有一个空格，末尾恰好一个 LF。字节数是无符号十进制，
只允许 1 至 5 位数字，除单独的 0 外不能有前导零。批次必须匹配当前等待的回执。
A 只允许 0 到 6,853，B 只允许 0 到 10,280。拒绝等长、超长、额外字段、未知原因、
错误批次和尾随输出。固定计划给出期望长度，不采信子进程提供的上限。
仍限制每行含 LF 至多 64 字节，最多两行，另核对测试日志和子进程状态。
直接运行接收测试且不设置此开关时，仍输出原有的 `QG106 reject length` 和 LF。

命令行上，成功时的标准输出逐字节不变。A 不完整时无成功输出，B 不完整时只保留 A 的回执。
两种情况均失败退出。标准错误保留原有的 `Rejected` 分类并补充批次、实收和应收字节数。
以 B 缺一个字节为例，若总共交付 17,134 字节，错误中应包含
`batch B received 10280 of 10281 bytes`。不打印消息片段、公钥或签名。这个提示不授权从
报出的偏移继续，失败批次仍须重新完整验收。它不能单独确定提前结束的原因。

## H110.3　验收

核心用例在短读和中断下覆盖空批、帧头、帧边界、缓冲边界和恰好少一个字节。
宿主用例用手写反馈核对两批的最小值和最大值，拒绝非规范数字、批次错位、缺少换行及多余反馈。
两种模式的自检都须收到 B 的 10,280 字节计数，同一分类下计数不符仍失败。
原有 30 秒交换上限、验证顺序和反馈时机保持不变。测试清单、反馈解析与断言须独立复核。

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
cargo test --frozen --lib tests::transfer_history_cases::session::short_batch_counts -- --exact
cargo test --manifest-path xtask/Cargo.toml --frozen session::tests::short_batch_reports -- --exact
cargo xtask session
```
