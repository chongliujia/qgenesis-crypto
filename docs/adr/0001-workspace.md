# ADR 0001 以一个库启动工作区

关于外部访问算术接口的决定已由 [ADR 0002](0002-internal-modules.md) 取代。
验证工具的布局和依赖边界已由 [ADR 0003](0003-rust-verification.md) 更新。

## 决定

Chapter 001 只保留一个面向使用者的库 `qgenesis-crypto`。根清单同时定义
Cargo Workspace，统一锁文件、Rust 版本、静态检查和发布设置。
`src/math.rs` 在库内实现非敏感参数的算术，外部只可调用经校验的接口。
核心测试放在 `tests/`。工程门禁已从 `tools/` 迁至独立的 `xtask/` 工作区，
其依赖不进入核心库的依赖图。

## 取舍

单独的教学库可以隔离可变时间示例。项目已取消教学交付，当前再拆出通用
数学库会多出一套公共接口，也容易让后续实现误用这些运算。现阶段用
模块可见性控制接口，保留一个可独立测试的库。代价是模块间仍可相互调用，
代码审查必须核对用途。

出现下列需求时，通过新的 ADR 决定拆分、依赖方向与测试范围。

- 秘密数据运算需要单独审查和禁止引用当前算术模块。
- 硬件后端或 FFI 需要不同的安全策略、目标平台或编译选项。
- 第二个独立消费者需要复用已稳定的类型或实现。

新增成员时同步修改依赖检查和反例，禁止按文章章节机械拆分。
参考 [Rust 工程范式 §05–08](https://chongliujia.github.io/posts/ai-native-high-assurance-rust-engineering/)
和 [Cargo 工作区文档](https://doc.rust-lang.org/cargo/reference/workspaces.html)。
