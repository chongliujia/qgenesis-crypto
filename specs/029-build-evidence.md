# Chapter 029　把一份本地构建与实际输入对应起来

从项目根目录运行 `cargo xtask evidence`。按 [ADR 0003](../docs/adr/0003-rust-verification.md)
由宿主工具产生一份本地 JSON 记录。使用与[离线实验](../docs/labs/offline-build.md)
相同的非敏感源码和公开样本。命令不接收私钥、凭据、文件路径或额外参数。
核心的可见性和[绑定评审顺序](../docs/adr/0005-language-bindings.md)保持不变。

## E29.1　确定被核对的内容

版本 `qgenesis.local-build.v1` 的记录区分四件事。

| 字段 | 对照方式 |
| --- | --- |
| `git` | 仓库根有 Git 元数据时，记录完整的 HEAD 和工作树是否有改动。暂存、未暂存和未忽略的新文件都计入。源码快照没有根级 Git 元数据时写为 null |
| `core_inputs` | 列出根清单、锁文件、工具链、项目 Cargo 配置及 src 下的 Rust 源文件，以仓库相对路径映射到实际内容的 SHA-256。计入新建和忽略的源文件 |
| `tools`、`vectors` | 分别记录宿主工具清单与锁文件摘要，以及冻结向量的数量和 SHA256SUMS 摘要。按独立必需清单复算所有向量并逐字节核对完整清单 |
| `build`、`artifact` | 记录 rustc、Cargo 版本、本机目标、构建模式、核心 rlib 文件名、字节数及 SHA-256 |

例如在同一次提交上改动一行 Rust 注释，Git 的 HEAD 没变，源码摘要会变化。
若只修改 README，工作树也可能变脏，核心输入摘要保持不变。比较两份记录时先核对
输入、工具链和平台，再比较产物。工具、文档、测试源码和各语言参考程序均未计入核心输入。

## E29.2　构建和失败语义

先核对核心工具链、依赖图和清单策略。在独立的空目录中分别放置 Cargo 缓存、
中间文件和最终产物。核心编译器指定为 PATH 中的 rustc。按其给出的本机目标，显式指定
`cargo build --lib --release --frozen --target <host>`。依据
[Cargo 构建选项](https://doc.rust-lang.org/cargo/commands/cargo-build.html#option-cargo-build---frozen)
和[缓存布局](https://doc.rust-lang.org/cargo/reference/build-cache.html)，
冻结构建不允许 Cargo 联网取依赖或修改锁文件，目标目录和中间构建目录分别设置。
预先安装指定工具链和链接器。调用宿主工具本身需先准备其锁定依赖。物理断网需在宿主层另行保证。

相同的源文件放在两个目录，编译器写入元数据的路径也可能不同。仅对此次子进程，
用 [CARGO_ENCODED_RUSTFLAGS](https://doc.rust-lang.org/cargo/reference/config.html#buildrustflags)
固定一项编译参数 `--remap-path-prefix=<工作树绝对路径>=/qgenesis`，不继承调用方的
额外 Rust 编译参数。目录名需为 UTF-8，不能含等号或 U+001F 参数分隔符。
JSON 只记录重映射的目标 `/qgenesis`。按
[rustc 路径重映射规则](https://doc.rust-lang.org/rustc/remap-source-paths.html)，
该操作尽量统一编译器记录的路径，不保证消除所有外部工具或环境带来的差异。

仅遍历 src 的普通目录，最多 8 层、512 个目录项，路径至多 200 字节。
源文件名限定 ASCII 字母、数字、点、下划线和连字符。拒绝符号链接和特殊文件。
单个录入文件最多 32 MiB。摘要用 macOS 的 `shasum -a 256` 或 Linux 的 `sha256sum` 复算。
哈希输出须按请求原序逐一返回正确的路径和 64 个小写十六进制数字。
构建前后比对记录的输入与 Git 状态。两次记录不同、摘要格式错误、必需向量缺失、
Git 存在但不可读取、构建失败、产物缺失或空产物均返回错误，不给出有效记录。
只采信退出码为 0 且 JSON 完整的输出。每次临时目录使用独占创建，最多尝试 128 次，
退出作用域时清理，不承诺进程异常终止后仍清理。

## E29.3　复算与限制

```sh
out=$(mktemp -d)
cargo xtask evidence > "$out/local-build.json"
cargo test --manifest-path xtask/Cargo.toml --frozen evidence::tests
```

建议将记录写入仓库外由自己管理的目录。验证发生在受信环境中，使用已审查的
源码、系统命令、工具链、配置与文件系统。采集期间应独占工作树。首尾检查无法
发现中途改变又还原的输入。记录不覆盖所有宿主环境和上层配置，也不对工具进程
的运行时间和内存给出保证。临时构建产物随目录一同清理，复算时会重新构建。

交付评审还要将同一受控提交关联至独立环境的测试、依赖公告版本、平台性能和
侧信道证据、SBOM、产物来源、签名和审核结论。此命令不执行上述流程。
参见[安全要求](../SECURITY.md)。本地记录没有发布授权，也没有做可复现构建或认证承诺。
