# Chapter 001 §6.3　非敏感整数的模运算

依据 [第一章 §6.3–6.5](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-001/)。
本次范围为输入校验、规范余数及其验收。项目不再交付教学示例。

## 内部契约

| 编号 | `crate::math` 接口 | 成功 | 失败 |
| --- | --- | --- | --- |
| M01 | `checked_mod_add(a: u64, b: u64, q: u64) -> Option<u64>` | 返回数学整数和在模 q 下的规范余数，允许未约减的操作数 | 仅 q = 0 返回 `None` |
| M02 | `mod_norm(a: i64, q: i64) -> Option<i64>` | 返回与 a 同余且位于 [0, q) 的整数 | 仅 q ≤ 0 返回 `None` |

M03　任何输入都不能 panic。q = 1 时结果恒为 `Some(0)`。加法先扩展到
`u128`，最大和为 2⁶⁵ − 2。正模数下余数严格小于 q，故可无损转回
`u64`。有符号路径先拒绝非正模数，覆盖 `i64::MIN` 与 −1 的组合。

M04　每次调用仅处理固定宽度标量，不分配堆内存，不访问外部资源。
调用者可控制全部输入。只支持非敏感参数，未作恒定时间保证。
部署硬件和延迟预算尚未确定，无性能准入结论。

## 兼容性

根据 [ADR 0002](../docs/adr/0002-internal-modules.md)，从 Chapter 002 起，
`checked_mod_add` 和 `mod_norm` 仅供库内调用。外部调用者须移除对
`qgenesis_crypto::math` 的依赖，目前没有公开替代接口。
早期的 `mod_add`、`mod_sub`、`mod_mul` 已移除。
`gcd_public` 和 `pow_mod_public` 属于原文的教学扩展，不纳入本库。

## 验收

| 编号 | 检查方法 |
| --- | --- |
| M01、M02 | `tests/internal/math.rs` 中的已知结果、负数、非法模数和整数极值 |
| M03 | debug 和 release 均运行小范围穷举与 7,028 组[冻结向量](../tests/vectors/README.md)。独立模型先约减再用距模数的差计算加法，用截断除法的残差验证规范余数 |
| M04 | 评审函数体、`no_std` 和依赖图。执行 `cargo xtask policy`，另行评审任何新增秘密数据路径 |

数学对照只能检验给定输入的功能。独立审查、侧信道评估和发布批准均未完成。
