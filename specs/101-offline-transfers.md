# Chapter 101　让 Rust 验签器读到写端实际发出的五帧

## T101.1　输入和输出

沿用 [T73](073-signed-stream.md)、[H74](074-transfer-corpus.md)、
[H75](075-transfer-history.md) 和 [I76](076-stream-interop.md) 的固定交易格式、纯
ML-DSA-65 标准、勘误、上下文、[样本与校验和](../tests/vectors/transfer-history.md)。
输入、中间量、文件和输出全部是非敏感的合成数据。只读一个有限流，签名者、公钥、
时间和初始状态不可由来路指定。测试程序在本机运行。无秘密路径、公开接口、FFI 或新依赖。
按 [ADR 0002](../docs/adr/0002-internal-modules.md)、
[0003](../docs/adr/0003-rust-verification.md)、[0004](../docs/adr/0004-secret-handling.md)、
[0005](../docs/adr/0005-language-bindings.md) 和 [0006](../docs/adr/0006-offline-and-transport.md)
保留核心与工具的边界。只在测试构建中调用私有 Rust 实现。

`cargo xtask offline transfer` 从重定向的标准输入读取 I76 的五帧。
成功时标准输出是下列 ASCII 行，行尾一个 LF。拒绝或核对失败时退出非零且不打印结果。
向故障输出设备写入时可能只送出部分内容，须同时核对完整输出、发送和接收进程退出状态。

```text
frames=5 applied=3 duplicates=2 state=[0, 2300, 10]
```

[读端](../tests/internal/transfer_history.rs)先跑内建正反例，再读取外部输入。
不把字节串与整份期望文件比较后就视为验签成功。使用 H75 原有的公钥登记、逐帧验证
和局部账本，当前时刻 14，有效期 [10,30)，公钥代次 4。每一笔都独立验证，包括两次重试。
仅成功验签后的正文可送入局部账本。核对当前帧的样本、首次回执和实时余额。
局部状态随测试进程消失。多个问题并存时，优先判整流长度，再按帧序和下表顺序处理。

| 结果 | 判据 |
| --- | --- |
| `length` | 不足或超过 17,135 字节，最多取 17,136 字节用于确认长度 |
| `frame` | 第一个不合法的长度头或不完整帧 |
| `signature` | 正文或签名改动导致验签不通过 |
| `account` | 签名通过但账本拒绝，例如第一笔就是序号 8 |
| `sequence` | 账本接受但与该位置指定的样本或回执不符，例如将第 3 帧改成第 2 帧 |
| `ok` | 五次验签和所有账本、样本、尾部检查通过 |

## T101.2　工具边界

[宿主工具](../xtask/src/offline.rs)预检向量，使用 [S100](100-verification-stack.md)
的隔离优化构建，确认对应完整测试名在必需清单中且只出现一次。每份输入启动一个新进程，
只运行一个精确测试。输入从标准输入送入，未传入预期判定。`QGENESIS_OFFLINE_REPLAY` 只选择
`transfer` 或 [`document`](102-offline-document.md)。内部判定行依次含 `QG101`、`transfer`、
上表的结果和单个 LF，字段间单空格。须同时满足进程成功退出、标准输出的测试名及通过数、
过滤数正确，标准错误与预期行逐字节相同。编译、启动、I/O、断言、意外退出、报告缺失或重复
都不能作为输入被拒绝的证据。报告对外输出前重新核对工作树清单。

直接模式拒绝终端输入，使用有限文件或确保写端最终关闭的管道。读取上界指应用从流中取出的
字节，系统或运行时可能预读。宿主另限阻塞时间、进程、内存和存储。假设工具、测试程序、
临时目录和工作树受信且静止。首尾核对不能发现期间变更后又恢复的内容。

## T101.3　复核

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
cargo xtask transfer send | cargo xtask offline transfer
cargo test --frozen --lib tests::transfer_history_cases::offline_five_frames -- --exact
```

先按 [README](../README.md) 备好工具链与锁定的开发依赖。
`cargo xtask offline` 在同一次新构建上复核五帧、I76 的八项异常、额外的有效重试错位、
[文件样本](102-offline-document.md)及 S100 的两项栈检查，无须 OpenSSL、Python、Go 或网络。
`cargo xtask verify` 也要求这批复核通过。额外运行 `cargo xtask transfer-interop`
时，保留 I76 的九种读写配对及 OpenSSL 验签，另将三个写端输出及八项异常原样交给 Rust
测试进程。原有汇总格式不变。独立审查输入顺序、判定分类、工具解析和验收清单。

[H104](104-fragmented-transfers.md)增加按帧提前拒绝的 `offline stream` 路径。
`offline transfer` 保持整流长度优先，两者在同一批输入上独立验签。
