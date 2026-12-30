# Chapter 045　复核源码和验收依据是否来自同一份快照

[第 029 章](029-build-evidence.md)把本地构建产物关联到核心输入。审查
[随机请求](043-request-plan.md)及[暂存生命周期](044-marker-lifecycle.md)时，
测试、规格和门禁的变化同样重要。按 [ADR 0003](../docs/adr/0003-rust-verification.md)
在宿主工具生成一份独立的文件清单。只处理公开、非敏感的仓库内容。

## R45.1　录入范围

- 固定文件包括根目录的 `.gitattributes`、`.gitignore`、`AGENTS.md`、`LICENSE`、
  `README.md`、`SECURITY.md`、`clippy.toml`、`deny.toml`、`rustfmt.toml`、
  `rust-toolchain.toml`、`.cargo/config.toml` 及根目录和 `xtask/` 各自的
  `Cargo.toml`、`Cargo.lock`。
- 递归检查 `src/`、`tests/`、`specs/`、`docs/`、`.github/`、`xtask/src/`。
  允许后缀 rs、md、c、go、py、svg、yml、yaml，另含 `.github/CODEOWNERS`、
  `tests/vectors/SHA256SUMS` 与[独立向量清单](../xtask/src/policy.rs)中的文件。
  检查目录内尚未提交的文件也计入。拒绝未知文件、隐藏项、嵌套的 target 目录、
  符号链接和特殊文件。向量要通过完整摘要核对。
- 不遍历 Git 元数据、构建输出、用户配置及其余根目录内容。清单只涵盖上述范围。
  不记录权限、时间戳、绝对路径、空目录、Git 提交、测试结果或工具链版本输出。
  文件名和摘要也可泄露信息，采集前须确认范围内没有私密材料。
- 相对路径至多 8 个组件、200 个 ASCII 字节。文件名字符限字母、数字、点、下划线和
  连字符。固定文件与递归目录项合计最多 512 项。单文件最多 32 MiB，总计最多
  128 MiB。假定工作树受信、静止且独占，目录扫描与读取之间没有并发修改。

## R45.2　复核协议

从项目根目录运行。两个环境都要预装固定工具链、锁定的工具依赖和第 029 章使用的
系统摘要命令。文件清单保存在仓库外。只采信退出码为零的完整输出。

```sh
out=$(mktemp -d)
cargo xtask review > "$out/review.json"
cargo xtask review check < "$out/review.json"
cargo test --manifest-path xtask/Cargo.toml --frozen review::tests
```

`review` 输出一行紧凑 JSON。首字段 `files` 按路径升序映射到原始文件用
64 个小写十六进制字符表示的 SHA-256，第二个字段 `schema` 为 `qgenesis.review.v1`。以一个 LF
结尾，含 LF 最长 160 KiB。按路径和摘要上界，每条记录不超过 270 字节。
`review check` 从有限文件或会关闭写端的管道读取，最多读取上限加一个字节。
它只比较收到的原始字节与本地重算的清单，从不使用输入中的路径访问文件。
成功无输出。内容变化、路径增删、额外空白、重复字段、截断、超长、参数或 I/O
错误均以非零状态退出。等待输入结束和外部工具的耗时没有保证。

## R45.3　评审记录

在受控环境记录完整提交号，导出相同的只读源码快照，保留候选清单的可信副本。
审查者用独立受信的工具和基线复算，分别核对实现、测试与规则的变更。对同一快照
记录验证命令、退出状态、工具链与目标、公告库版本和人工结论。复算清单相等只表明
录入范围内的文件吻合。替换程序和清单的同一方可一并改变结果。这里不确认来源、
提交归属或审查人员身份，不签名，不授予[秘密处理或发布许可](../SECURITY.md)。

测试用公开的 `abc` 和手写的已知摘要建立临时目录，分别验证额外文件、原文修改、
删除、向量不符、符号链接、资源上限、截断、重复或错误输入的拒绝行为。
