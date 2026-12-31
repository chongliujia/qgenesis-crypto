# Chapter 064　把管理员状态和收件人登记作为一次提交恢复

[059](059-directory-admin.md) 的一条管理指令可能同时推进两个时钟。即使签名有效而权限不足，
两份记录也都可能变化。按 [ADR 0002](../docs/adr/0002-internal-modules.md)、
[0003](../docs/adr/0003-rust-verification.md)、[0004](../docs/adr/0004-secret-handling.md)
和 [0006](../docs/adr/0006-offline-and-transport.md) 仅处理非敏感公开数据。
[内部配对入口](../src/poly/mlkem/recipient/update/admin/pair.rs)没有依赖、文件操作、锁、私钥或外部 API。

## D64.1　双份快照与一份记录

`admin.paired_checkpoint(&slot)` 要求两者的收件人、用途和参数集完全相同，
否则返回 Route。调用方保证两者来自同一份经过核实的活动状态，采集和提交期间持有独占锁。
`bytes()` 按顺序借出 [QGS1](055-mlkem-snapshot.md) 与 [QGA1](063-administrator-snapshot.md)。
前者最多 851 字节，后者最多 841 字节。两者时钟各自保存，禁止强行同步。

`record()` 将 QGS1 的 32 字节 seal 与 QGA1 的 32 字节 seal 依次拼接为 64 字节。
宿主按设备、路由和管理员身份独立保护整份最新记录，一次替换，不得分别选择两段。
宿主测试沿用 061 的每份文件最多 852 字节的读取限制，进入核心后按各自上限校验。
输入只有原始字节和可信配置，固定长度检查先于摘要计算。
可信公钥配置仍按 063 另行管理。更换管理员公钥时还须以同一次受保护的提交切换相应配置。

`Administrator::restore_pair(route, grant, scheme, key, (recipient, administrator), trusted_record)`
先检查可信记录恰为 64 字节，否则返回 Record。用前一段核对收件人快照，后一段核对管理员快照。
两次恢复使用同一条受信路由，依次保留 Recipient 和 Administrator 下的原始错误。只有两份均通过
才交付完整的 (Slot, Administrator)。不从文件选择管理公钥，不执行任何签名指令。
每次调用至多一次 055 和一次 063 恢复。错误不返回任一可用对象。

## D64.2　验收

- [签名测试](../tests/internal/mlkem_admin_pair.rs)先执行换钥，再拒绝权限不足的有效撤销。
  两份快照的时间均须保存。拒绝混用新旧快照、对调记录两段、错误长度、越权配置和不同路由。
- [文件测试](../tests/internal/mlkem_process_pair.rs)沿用 [061](061-process-recovery.md)
  的隔离目录、写锁、等待预算与独立读进程。应用已分别授权对 Bob 的收件人登记和管理员执行撤销。
  使用两组完整候选 A、B。持锁采集、写入备用组并回读。中断后再次取得锁时，从已提交的 A
  重新验证并处理本地操作，覆盖错误的 pending 和损坏的备用快照，核对后才替换唯一的提交记录。
  读进程只按已提交记录验证每一组，最多两组。替换前恢复 A，替换后恢复 B。
  将两组管理员快照对调后，即使分散的两份数据各有一份能通过，也必须拒绝整组恢复。

执行 `cargo test --frozen --lib poly::mlkem::recipient` 及优化版本。除 061 既有限制外，
普通文件只能模拟独立的可信记录。若能修改可信记录，或宿主在采集时已经混用旧授权，
这里无法证明它们最初确实来自同一笔事务。无完整候选时停止交付，不自行回退或清理状态。
