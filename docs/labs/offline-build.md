# Chapter 030　无外网环境中的核心构建

在有网环境预装 [Rust 工具链](../../rust-toolchain.toml)、目标平台标准库和链接器。
带入锁定源码和 [测试向量](../../tests/vectors/README.md)。交接时通过可信渠道核对来源和摘要。
以下两种方式都从仓库根目录运行。

## 检查是否依赖已有 Cargo 缓存

```bash
(
  set -eu
  fresh=$(mktemp -d)
  export CARGO_HOME="$fresh/cargo" CARGO_TARGET_DIR="$fresh/target"
  export CARGO_NET_OFFLINE=true
  cargo build --release --lib --frozen
  cargo test --frozen --quiet
  cargo test --release --frozen --quiet
  printf 'Temporary build directory: %s\n' "$fresh"
)
```

[`--frozen`](https://doc.rust-lang.org/cargo/commands/cargo-build.html#option-cargo-build---frozen)
禁止 Cargo 访问网络和修改锁文件。该选项不能隔离其他进程。rustup 若未安装指定工具链，
可能尝试联网。临时目录只保留本次构建的产物。

## 在容器层禁用网络

先准备好 Linux amd64 的官方 Rust 1.100.1 Bookworm 镜像。用仅包含仓库文件的只读快照，
将下面的 `$PWD` 指向快照根目录。避免把工作目录中的凭据、Git 历史或构建产物一起带入。

```bash
docker run --rm --pull=never --network none --platform linux/amd64 \
  -v "$PWD:/snapshot:ro" -w /work rust:1.100.1-bookworm bash -ec '
    export RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu
    export CARGO_HOME=/tmp/cargo-empty CARGO_NET_OFFLINE=true
    export CARGO_TARGET_DIR=/tmp/fresh-build
    cp -R /snapshot/. .
    rustc -vV
    cargo -V
    cargo build --release --lib --frozen
    cargo test --frozen --quiet
    cargo test --release --frozen --quiet
  '
```

[`--network none`](https://docs.docker.com/engine/network/drivers/none/) 隔离外部网络。
确认两次测试都实际运行核心与文档测试，退出码为 0。仅用空缓存运行 `xtask` 会缺少它独立的
工具依赖。完整验证环境先通过 `cargo xtask bootstrap` 准备并校验，之后离线运行
`cargo xtask verify`。在受控联网环境定期运行 `cargo xtask audit`，记录 RustSec 版本。
离线设备按供应链策略接收更新。

编译和公开向量测试无需本地密钥。运行时的密码学随机源、持久时间、信任锚和吊销信息另按
[ADR 0004](../adr/0004-secret-handling.md) 及 [ADR 0006](../adr/0006-offline-and-transport.md)
设计。随机源失败时停止需要随机数的操作，不能使用时间戳、设备序号或固定种子代替。
