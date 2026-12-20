# QGenesis Crypto

用 Rust 构建后量子密码库。当前只包含处理非敏感数据的内部模块。
尚未实现密钥封装或签名，禁止用于真实密钥或资产。

## 模块与兼容性

| 章节 | 内部模块 | 契约 |
| --- | --- | --- |
| [Chapter 001 §6.3](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-001/) | `math` | [非敏感整数模加与规范余数](specs/001-modular-arithmetic.md) |
| [Chapter 002 §4](https://chongliujia.github.io/posts/qgenesis-crypto-chapter-002/) | `bitops` | [64 位字的位索引与单比特掩码](specs/002-bit-operations.md) |

**破坏性变更**　`qgenesis_crypto::math` 已改为私有模块。请移除对该路径的外部依赖。
目前没有公开 API。只有通过规范核对和安全评审的成熟密码学原语才会对外开放，
详见 [ADR 0002](docs/adr/0002-internal-modules.md)。

## 本地验证

项目的库、测试和工程检查逻辑均用 Rust 编写。仅编译或测试核心库时，
准备 Rust 1.100.1 和系统链接器，在仓库根目录运行 `cargo test --frozen`。
核心测试没有第三方依赖，也不需要另行安装验证工具。

完整验证平台为 Linux x86_64。准备 rustup、系统链接器、Git、curl、tar、
gzip 和 sha256sum。在仓库根目录执行以下命令。

```bash
rustup show active-toolchain
cargo xtask bootstrap
cargo xtask verify
cargo xtask audit
```

首次安装需要联网。`bootstrap` 获取独立工具的锁定依赖，校验 cargo-nextest
与 cargo-deny 的固定发布包，将二者安装在 `target/tools/`。
根目录执行 `cargo clean` 后需要重新运行 `bootstrap`。

- `cargo xtask fast` 快速编译检查核心库。单独运行 `cargo xtask policy` 可检查
  工作区规则、向量摘要、门禁反例和两个工作区的依赖来源及许可证。
- `cargo xtask verify` 包含上述检查、两个工作区的格式与 Clippy 检查、核心库
  debug 和 release 测试、文档及外部可见性验证。安装完成后可离线运行。
- `cargo xtask audit` 联网更新 RustSec 公告，审查两个工作区并记录公告库提交。

## 独立验证

[历史参考向量](tests/vectors/README.md)保留了原任意精度整数模型给出的
7,028 组数学样本与 64 个掩码。[差分测试](tests/internal/differential.rs)
分别将实现和另一套 Rust 计算方法与这些答案比较。检查命令不会覆写向量。

## 工程范围

遵循[高可信 Rust 工程范式](https://chongliujia.github.io/posts/ai-native-high-assurance-rust-engineering/)。
核心库使用 Rust 2024 Edition 和 `no_std`，禁止 unsafe，无第三方 crate。
独立工具只直接依赖锁定的 TOML 和 JSON 解析库，见 [ADR 0003](docs/adr/0003-rust-verification.md)。
拆分条件见 [ADR 0001](docs/adr/0001-workspace.md)。
[工程规范](AGENTS.md)约束日常开发，[安全边界](SECURITY.md)列明发布前缺少的证据。
