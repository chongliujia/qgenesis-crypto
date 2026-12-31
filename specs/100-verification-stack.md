# Chapter 100　公开验签的对象大小和宿主线程栈请求

## S100.1　检查范围

[核心测试](../tests/internal/stack_budget.rs)沿用 [M78](078-streaming-mldsa.md)、
[S79](079-streaming-slh.md)、[D80](080-document-verification.md) 和
[R81](081-document-readback.md) 的标准版本、勘误、纯模式、参数、编码和错误。
输入和中间值全为非敏感公开样本。遵循 [ADR 0002](../docs/adr/0002-internal-modules.md)、
[0003](../docs/adr/0003-rust-verification.md)、[0004](../docs/adr/0004-secret-handling.md)
及 [0006](../docs/adr/0006-offline-and-transport.md)。线程和输出限于测试及宿主工具，
无新依赖、秘密、外部接口或构建设置变更。

仅检查当前代码和指定工具链下的三个状态对象、特定验签调用路径。采用以下本地回归预算。
它们不改变算法规定，也不能用来替调用方分配裸机工作区。

| 对象或请求 | 字节限制 | 依据 |
| --- | ---: | --- |
| ML-DSA 的 `Verification` | 200–512 | 含一个 SHAKE 吸收状态，200 字节置换区加借用视图等 |
| SLH-DSA 的 `Verification` | 200–512 | 散列枚举须容得下 SHAKE 变体，另有输入视图 |
| `Document` | 400–1,024 | 同时含验签引擎和独立 SHA3-256，沿用 [P87.3](087-portable-core.md) 上限 |
| 每个新验签线程的栈请求 | 524,288 | 选定 512 KiB 作为本机复核条件，固定请求，不搜索失败阈值 |

前两项各预留最多半个既有 1 KiB 文档预算。下限用于发现漏计、报告缺失或表示变化。
`Document` 还须至少能装下较大的引擎状态加 200 字节独立置换区。
静态测试通过 [size_of](https://doc.rust-lang.org/std/mem/fn.size_of.html)
按实际目标编译布局检查，计入填充，不递归加上借用切片指向的字节，不固定 ABI。
同时在宿主和 WASI 上运行。线程测试只在原生目标运行。

## S100.2　独立样本与运行方式

使用[签名向量](../tests/vectors/transfer-signatures.md)每行的第一组默认签名和对应公钥，
文件 `transfer-signatures.txt` 的 SHA-256 为
`5eb30e6de88f06f2c213447d88d7195ebf0076679d298e5a999c958e6e0d49fe`。
覆盖 ML-DSA-44、65、87 和 SHA2、SHAKE 各自的 128s、128f、192s、192f、256s、256f。
外层测试在创建线程前解码样本，构造 [F01](039-transaction.md) 的 114 字节交易和
预期 SHA3-256，使用 `QGX/TX/v1`。一次只启动一个作用域线程，传入借用切片。
线程内的验签路径不显式分配堆，不包含样本解码和报告写出。

1. 登记第 4 代公钥，窗口 [10,30)。时刻 14 用正确签名开始，按每片 19 字节吸收正文。
   终结后按每片 17 字节回读，时刻 15 再核准。核对 F01 冻结摘要、长度 114、代次 4。
2. 时刻 16 原签名不变，把正文偏移 98 从 e2 改成 e3。开始和更新应成功，
   终结必须返回 `InvalidSignature`。验签执行错误不算成功拒绝。
3. 时刻 17 将原签名截短一个字节，必须在读正文前返回 `InvalidSignature`。

任一线程创建、加入或结果检查失败均视作失败。创建线程使用
[Builder::stack_size](https://doc.rust-lang.org/std/thread/struct.Builder.html#method.stack_size)。
平台实际分配可能更大。这里只验证一次固定请求下的执行结果，不测量栈峰值，
也不证明最小可用栈、最坏输入空间、嵌入式运行或恒定时间。

## S100.3　命令与验收

[宿主工具](../xtask/src/stack.rs)只接受 `cargo xtask stack`。限静止的受信项目根目录和
本地受信工具链。先记录 [R45](045-review-manifest.md) 清单并检查向量，再在独占临时目录
用空 Cargo 主目录、`--frozen --release --lib` 和显式宿主目标编译测试。
按 Cargo JSON 检查唯一新建的核心测试、优化级别 3、关闭调试断言、启用溢出检查、
无特性、预期构建位置及成功结束标志。仅运行临时目录里的普通文件，大小 1 字节至 32 MiB。
编译失败和测试进程失败分开报告。外部工具时间和磁盘配额由运行方控制。

独立启动该测试程序，按两条完整测试名精确匹配。复用 P87 的逐名和汇总检查，
要求两项通过、其余测试数等于核心清单长度减二。另从测试进程读取唯一一行资源报告，
核对实际请求、15 组参数和静态大小。拒绝漏项、额外输出、非规范数值、越界和错配。
再次检查源码清单未变才在标准输出写出一行 `qgenesis.stack.v1` JSON。
包含源码清单摘要、构建信息、三个静态大小、线程栈请求和三类检查次数。未测峰值。

```sh
cargo test --frozen --lib tests::stack_budget
cargo test --frozen --release --lib tests::stack_budget
cargo test --frozen --manifest-path xtask/Cargo.toml stack::tests
cargo xtask stack
```

按 ADR 0003 分开审查资源预算、必需测试清单、静态范围和报告检查。测试覆盖对象大小的
下限、上限与两侧越界，报告错项及编译配置、路径、数量和完成状态错误。

[离线检查](101-offline-transfers.md)与本章共用[优化测试构建](../xtask/src/host_tests.rs)。
`cargo xtask verify` 和 `cargo xtask offline` 要求同一构建中的两项栈测试和资源行通过。
仍由 `cargo xtask stack` 单独生成带源码摘要的 JSON。
