# Chapter 085　区分核心库和宿主工具的 Cargo 组件清单

## B85.1　输入和边界

按 [ADR 0003](../docs/adr/0003-rust-verification.md) 在[宿主工具](../xtask/src/sbom.rs)
内处理公开、非敏感的包信息。固定以下两个单包工作区，无用户路径参数。

| 命令 | 清单及同目录锁文件 | 根组件及直接依赖 |
| --- | --- | --- |
| `cargo xtask sbom core` | `Cargo.toml` | `qgenesis-crypto`，library，无依赖 |
| `cargo xtask sbom tools` | `xtask/Cargo.toml` | `qgenesis-xtask`，application，`serde_json` 和 `toml` |

要求可信、静止的仓库、工具链、Cargo 配置与本地缓存。联网准备时可执行
`cargo fetch --locked --manifest-path xtask/Cargo.toml`。仅编译过宿主工具可能缺少
某些平台或条件下的依赖。离线时设置 `CARGO_NET_OFFLINE=true`，外层别名也不联网。
内层运行 [cargo metadata](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html)
`--format-version 1 --frozen --all-features --manifest-path <固定清单>`，不做平台过滤。

## B85.2　逐包和逐边核对

- 清单和锁文件须为普通文件，各至多 128 KiB。Cargo 标准输出最多 2 MiB。
  接受格式 1 的解析图和格式 4 的 `Cargo.lock`，包数为 1 至 64。
  要求解析根、唯一工作区成员、根名和本地清单路径一致。仅根包为本地来源，无归档摘要。
- 按[仓库策略](../deny.toml)每个包名只允许一个版本，锁文件直接依赖使用裸包名。
  包名限 1 至 64 字节 ASCII 字母、数字、下划线及连字符。版本来自 Cargo，
  限 1 至 64 字节 ASCII 字母、数字、点、连字符和加号。锁定版本含构建元数据须完全一致。
  其他包两处来源都须为 `registry+https://github.com/rust-lang/crates.io-index`。
  注册表包的 SHA-256 取自锁文件 `checksum`，恰好 64 个小写十六进制字符。
  这是 [Cargo 归档校验值](https://doc.rust-lang.org/cargo/reference/registry-index.html)，
  格式 1 不保证输出该字段，如有则核对。生成器不另行打开归档、重算摘要或鉴定缓存来源。
- Cargo ID 只在内存中作不透明关联键。锁文件、包表和节点须一一对应，
  同时核对 `dependencies`、`deps[].pkg` 与锁定的直接依赖。拒绝重复、缺项、
  多项、悬空引用、自引用及根不可达的节点。采用 Cargo 声明的 SPDX 表达式，
  仅允许 `MIT`、`MIT OR Apache-2.0`、`Apache-2.0 OR MIT`、`Unlicense OR MIT`
  和 `(MIT OR Apache-2.0) AND Unicode-3.0`。新增表达式需审查，不做许可证裁决。

## B85.3　可复核的输出

遵循 [CycloneDX 1.6 JSON Schema](https://cyclonedx.org/schema/bom-1.6.schema.json)。
文档版本为整数 1，`metadata.component` 标识根，引用为 `local:<名称>@<完整版本>`。
`components` 仅列注册表包，以 Cargo PURL 作 `bom-ref`，版本中的加号编码为 `%2B`。
每个包都有一条 `dependencies` 记录，叶的 `dependsOn` 为空数组。
按包名升序排列组件、节点及各自的直接依赖。属性记录工作区和解析范围。
省略时间、序号、本地路径和 Cargo ID。紧凑 JSON 加单个 LF 合计最多 256 KiB。
仅采信成功退出且完整的输出。参数、工具、解析、限额、核对及读写失败均报错，
写出失败可能留下前缀。外部程序用时、内存和磁盘占用需另行约束。

```sh
out=$(mktemp -d)
export CARGO_NET_OFFLINE=true
cargo xtask sbom core > "$out/core.cdx.json"
cargo xtask sbom tools > "$out/tools.cdx.json"
cargo xtask sbom tools > "$out/again.cdx.json"
cmp "$out/tools.cdx.json" "$out/again.cdx.json"
cargo test --manifest-path xtask/Cargo.toml --frozen sbom::tests
```

测试使用手写图，涵盖空核心、非空宿主、乱序、位置变化、摘要、许可、版本、
来源、依赖关系、限额及不支持的选择器。清单记录 Cargo 的解析结果，无法说明
某次编译实际链接的包、系统库、编译器或外部程序。源码与产物另用
[R45](045-review-manifest.md) 和 [E29](029-build-evidence.md) 关联。
清单不提供签名、漏洞结论、独立评审或发布授权。
