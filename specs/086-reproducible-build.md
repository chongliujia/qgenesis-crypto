# Chapter 086　从两个源码目录复核同一份核心库

## R86.1　输入与隔离

从项目根目录运行 `cargo xtask reproduce`，无参数，不读标准输入。仅用于本机受信、
独占、静止的公开工作树。只操作宿主工具，不改变核心库、外部接口或发布权限。
沿用 [R45](045-review-manifest.md) 的范围、路径和资源上限，重新核对向量。
清单包括未提交的文件，采集前确认其中不含秘密。使用本次本机生成的清单复制
普通文件到新建的独占目录，不接受外部清单指定复制路径，不复制 Git、缓存和目标目录。
副本的完整清单须和原件逐字节相同。

原件与副本各通过一次仓库策略检查。两次构建分别以原件、副本为工作目录，沿用
[E29](029-build-evidence.md) 的宿主目标、路径重映射和
`cargo build --quiet --lib --release --frozen --target <host>`。
每次使用不同的新临时目录，分别指定空的 Cargo 主目录、目标目录和中间目录。
要求已安装指定工具链、锁定的宿主工具依赖和系统摘要命令。工作树、两处构建路径
及其上层配置、工具链和环境变量都须受信，且不得使用外部构建缓存。

## R86.2　比较与输出

构建前后复算两棵树的清单。只读取每次构建对应宿主目标的
`release/libqgenesis_crypto.rlib`，须为 1 字节至 32 MiB 的普通文件。
比较长度和完整原始字节，逐块读取，检查尾部。分别复核两个文件的 E29 记录，
包括文件名、字节数和 SHA-256。构建或工具失败、清单变化、产物不合格、
文件内容或记录不同、读写失败均返回错误。全部检查成功后才输出一行紧凑 JSON，
以 LF 结尾。只采信退出码为 0 且完整的报告。

- `schema` 为 `qgenesis.reproduce.v1`，`builds` 为整数 2。
- `review_sha256` 是 R45 清单原始字节（含末尾 LF）的 SHA-256，用 64 个小写十六进制字符表示。
- `build`、`artifact` 结构与 E29 相同。报告不附本机目录、采集时间或 Git 元数据。

## R86.3　复核范围

```sh
out=$(mktemp -d)
cargo xtask review > "$out/review.json"
cargo xtask reproduce > "$out/reproduce.json"
cargo xtask review check < "$out/review.json"
cargo test --manifest-path xtask/Cargo.toml --frozen reproduce::tests
```

在仓库外保存报告。可用 `shasum -a 256` 或 `sha256sum` 复算清单摘要。
测试应覆盖复制边界、输入变化、错误或缺失产物、不同长度、等长差异及摘要不符。
首尾核对无法发现中途修改又恢复的输入。临时目录沿用 E29 的清理方式，
不限制外部工具运行时间和磁盘开销。两次字节相同只说明本次同一宿主上的两个
构建一致。它无法证明其他环境复现、编译器可信、密码实现正确或通过独立安全评审。
