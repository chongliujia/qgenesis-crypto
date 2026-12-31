# Chapter 087　用同一组公开输入检查 32 位和 64 位核心

## P87.1　目标机上的长度与工作区

[回归测试](../tests/internal/portable.rs)仅使用公开的整数声明、原文、公钥与签名。
所有中间量均非敏感。沿用库内接口，保持 [ADR 0002](../docs/adr/0002-internal-modules.md)
与 [ADR 0004](../docs/adr/0004-secret-handling.md) 的边界。三项测试只使用固定大小的
本地值及编译时嵌入的向量，无外部输入、时钟、文件、子进程或随机源。

`target_width_and_workspace` 在目标程序里按实际指针大小选择期望值，wasm32 必须为 32 位。
核对最高可表示值和首次不能表示的值，转换溢出必须失败，不能只保留低位。
这些界限沿用[第 026 章](026-c-abi.md)对单个字节区间的约束。
只做整数换算，不伪造地址或超大切片，不调用 C。

| 目标指针 | `isize` 首次不能表示的正数 | `usize` 首次不能表示的正数 | 最高单比特对齐声明 |
| --- | ---: | ---: | ---: |
| 32 位 | 2³¹ | 2³² | 2³¹ |
| 64 位 | 2⁶³ | 2⁶⁴ | 2⁶³ |

按 [W67](067-mlkem-workspace.md) 的九个固定总长核对三个参数集的生成、封装和
解封装计划。对齐为 8 时，少一字节返回 `Capacity`，恰好足够时通过。
最高单比特对齐配合最大容量可通过，两者均为最大值时先报 `Alignment`。
再逐段核对最大计划的偏移和缺席段。全程只检查数字，不分配工作区。

## P87.2　请求次数、字节数与世代

`public_request_budgets` 依照 [R43](043-request-plan.md) 和 [R66](066-source-readiness.md)
核对 ML-KEM-1024 的公开请求计划。生成要求先 d 后 z，每项 32 字节，声明强度 256 位。
次数或字节数分别少一时，另一项即使很大也要返回 `Budget`，不发起回报。
另以两次、63 字节的额度检查拒绝后仍可执行一次封装计划。以最高单比特作为足额预算，
要求两次回报顺序和长度准确。
回报 `usize::MAX` 应在第一项以 `Plan(Count)` 终止。世代号相差 2³² 时，低 32 位
相同也必须返回 `Stale`。这两类失败之后原实例均须拒绝复用，返回 `Unavailable`。
回报函数只传递字段名与计数。

## P87.3　分块验签和读回

`wide_document_lengths` 用 [F01](039-transaction.md) 的 114 字节原文和
[公开 ML-DSA-65 签名](../tests/vectors/transfer-signatures.md)检查
[D80](080-document-verification.md) 与 [R81](081-document-readback.md)。
沿用原有算法、参数、编码和勘误。固定用途为 `QGX/TX/v1`，不执行交易或入账。

- 声明 2³² + 114 字节、上限 114 时返回 `DocumentLimit`。把上限提高到声明值后，
  只给出签名正确的 114 字节，终结仍须返回 `DocumentLength`。实际不读取数 GiB 数据。
- 原文恰好 114 字节时，分块验签和按另一种块宽读回应通过。
  [单次 SHA3-256](025-sha3-256-candidate.md) 和接收结果须分别匹配 F01 的冻结摘要。
  版本与时间采用超过 2³² 的值，检查[回退拒绝及完整版本](040-verification-keys.md)。
- 两种位宽均沿用 D80 和 R81 的状态大小上限。依次检查 `Document`、`Pending`、
  `Readback`、`Confirmed`、`Accepted` 至多 1,024、192、448、192、64 字节。
  此处只约束状态本身，不能据此推断调用栈峰值、外部 ABI 或硬件上的内存用量。

## P87.4　可移植性复核命令

`cargo xtask portable` 从静止、受信的项目根目录执行。仅使用本地公开输入、
受信的编译器和运行时，临时文件均在独占目录，Cargo 使用空主目录和 `--frozen`。
运行前为固定工具链安装两个目标及支持 Preview 1 的 Node.js。编译错误、进程退出
异常、缺少用例、重复、忽略或断言失败均须报错。外部工具的执行时间与磁盘预算由操作者控制。

1. 用 `rustc --print cfg` 确认宿主的 64 位指针宽度和两个 32 位目标的架构、系统和指针宽度。
   对 [thumbv7em-none-eabi](https://doc.rust-lang.org/rustc/platform-support/thumbv7em-none-eabi.html)
   做优化的库构建，沿用 E29 的源码根路径重映射。拒绝标志分隔符和含等号的根目录。
   核对普通文件、长度（至多 32 MiB）和归档头，记录名称、长度及 SHA-256。
   自动按 [R86](086-reproducible-build.md) 换源码路径重建，复核 ARM 库的完整字节。
   记录构建次数和复核清单摘要。原工作树的清单在全套测试后必须不变。不作上板或栈空间保证。
2. 在宿主执行完整优化测试，按 [CORE](../xtask/src/inventory.rs) 逐名确认所有结果。
3. 编译 [wasm32-wasip1](https://doc.rust-lang.org/rustc/platform-support/wasm32-wasip1.html)
   优化库测试，从 [Cargo 消息](https://doc.rust-lang.org/cargo/reference/external-tools.html#json-messages)
   核实唯一的本地测试模块、完成标志、文件长度（至多 32 MiB）和模块头。
   使用 [Node 的 WASI 入口](https://nodejs.org/docs/latest-v24.x/api/wasi.html)
   启动刚生成的可信模块，不传入环境或预打开目录。该入口不提供安全隔离。
4. 在 Rust 中核对模块列出的全体测试与 CORE 完全相同。逐名执行可移植项，核对
   [测试程序](https://doc.rust-lang.org/rustc/tests/index.html) 的成功记录与总数。
   [宿主专用清单](../xtask/src/portable.rs)逐名限定需要多线程、进程、文件系统或
   panic 展开的项目，仍须在步骤 2 通过。最初为 15 项，[第 092 章](092-verifier-restart.md)
   和[第 095 章](095-ledger-restart.md)各增加 1 项必须启动子进程的恢复用例。
   [第 098 章](098-ledger-coordinator.md)和[第 099 章](099-ledger-writers.md)
   增加 3 项独立进程用例，[第 100 章](100-verification-stack.md)增加 1 项宿主线程用例，
   再加上[第 108 章](108-durable-session.md)的 6 项会话和进程通信测试，
   以及[第 109 章](109-command-journal.md)的 4 项跨命令账本用例，合计 31 项。
   原有 24 项登记测试（含 5 项回执和 5 项归档）加上
   [第 103 章](103-attached-signature.md)的 6 项随附签名测试和
   [第 105 章](105-attached-prefix.md)的 4 项输入余片测试，共 34 项登记测试。
   这些测试、4 项跨代账本测试、验签状态对象大小检查和
   [第 104 章](104-fragmented-transfers.md)的逐帧接收测试均在两边执行。
   [第 106 章](106-transfer-session.md)的 4 项和[第 107 章](107-session-journal.md)的 3 项测试以及
   [第 110 章](110-session-length.md)的 1 项短输入测试也在两端执行。
   双向进程管道由宿主工具驱动。
   不得根据失败结果动态改变集合。
   新增用例默认也在 WASI 执行。原有的原生 debug 和 release 门禁保持完整。

成功输出一行 `qgenesis.portable.v1` JSON，区分裸机构建、宿主通过数、WASI
通过数及宿主专用数。此额外命令不改变 `verify` 的平台和工具前提。
