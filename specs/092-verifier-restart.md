# Chapter 092　读回之后，另一个进程改了验签登记

## V92.1　对象和信任来源

[宿主测试](../tests/internal/verifier_restart.rs)只使用合成、非敏感的公开输入、
中间值及结果。沿用 [K40](040-verification-keys.md)、[P71.3](071-pinned-verifier.md)、
[V89](089-verifier-registry.md)、[V90](090-verifier-checkpoint.md) 和
[D91](091-verifier-document.md) 的算法、版本、编码和勘误。
使用 [F01](039-transaction.md) 的 114 字节原文与已知摘要，以及
[外部签名样本](../tests/vectors/transfer-signatures.md)第二行的两对 ML-DSA-65
公钥和签名。身份 `desk-7`，用途 `QGX/TX/v1`，时间窗 [10,50)，公钥 A、B
分别为第 4、5 代，完整 DER 指纹由 P71.3 独立提供。轮换时用 `Replacement { pin, der }`
一起传入该代的可信配置和待核对公钥。只核对签名与接收条件，不处理交易。

遵循 [ADR 0003](../docs/adr/0003-rust-verification.md)、
[0004](../docs/adr/0004-secret-handling.md) 和 [0006](../docs/adr/0006-offline-and-transport.md)。
没有公开 API 或依赖变化。[进程控制](../tests/internal/verifier_restart/process.rs)
使用 [F83](083-document-store.md) 的独占临时目录和协作进程假设。
父进程是唯一受信管理者，串行更新登记，维护最新的配置、摘要和时钟。
父子间的独立管道传递测试用的 35 字节记录，前三个字节是修订号、代次和观测时刻，
均为手工指定的小整数，随后为 32 字节最新摘要。子进程将三个整数无损扩展为 u64。
它们不改变 QGV1 的编码。磁盘上的 `record` 是可替换的候选快照，不能提供受信摘要。

## V92.2　进程边界

每次启动同一测试程序的新进程。子进程以管道中的配置及摘要恢复登记，按每片 19 字节
对 F01 验签，再从磁盘读回受控副本 `body`，检查恰为 114 字节，按每片 17 字节
核对。只有取得 `Confirmed` 才建立独占标记 `ready`，等待第二份管道记录。
父进程见到标记后才能变更当前登记或替换该轮快照。第二份记录发出后直到子进程退出，
父进程不再改写文件或授权。子进程必须重新打开快照、重新恢复并按 D91 最终授权。
不得沿用开始时的登记，不得在恢复失败后回退到首次登记。成功时逐项核对原文长度、
完整独立摘要和公钥代次。副本全程不可变。

| 开始登记 | 父进程的操作 | 预期结果 |
| --- | --- | --- |
| 修订 7，A，时刻 10 | 保持不变，另一次在读回后替换为损坏快照 | 分别为接受、`Seal` |
| 修订 7，A | 时刻 11 暂停，修订 8 | 旧结果为 `Revision`，新进程为 `Suspended` |
| 时刻 12 恢复至修订 9，A | 时刻 13 再暂停，14 再恢复，修订 11 | 起止都允许且同钥，旧结果仍为 `Revision` |
| 修订 11，A | 时刻 15 换为修订 12，B | 旧结果为 `Revision`，新进程可接收 B 的签名，用 A 申请第 6 代为 `Retired` |
| 修订 12，B | 时刻 16 撤销，修订 13 | 旧结果为 `Revision`，新进程为 `Revoked` |

时刻 20 管理者再次验签，须得到 `Revoked`，修订号仍为 13，保留最高时刻 20。
分别放回修订 12 启用快照、同修订 13 时刻 16 的快照、最新快照的单比特改动，
独立管道仍提供最新摘要，新的进程均须得到 `Seal`。恢复正确快照后，时刻 19
为 `ClockRollback`，时刻 20 为 `Revoked`。

## V92.3　上界和验收

至多 128 次尝试独占建目录，Unix 权限为 0700。每次完整测试启动 14 个子进程，
同一时刻至多一个。每个子进程读至多两份管道记录、两个候选快照，每次读快照
上限 847 字节（含一个超长探测字节）。父进程等候标记或退出各限 60 秒，
超时或失败时尝试终止并回收子进程，在受控目录中清理固定文件。父进程离开时
管道关闭，等待中的子进程不能把 EOF 当成授权。仅认可约定的非零业务退出码，
零次执行、异常退出、错误种类不符均使测试失败。此测试只在宿主机运行。
不覆盖受信记录本身的回滚、恶意本机写者、断电持久性或多机协调。

```sh
cargo test --frozen --lib tests::verifier_restart::refresh_after_readback -- --exact
cargo test --frozen --release --lib tests::verifier_restart::refresh_after_readback -- --exact
cargo xtask document recover
```
