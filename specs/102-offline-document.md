# Chapter 102　给本地文件做独立验签和回读

## D102.1　输入与身份

`cargo xtask offline document` 与 [P84](084-document-pipe.md) 接收相同的固定原文，
沿用 [D80](080-document-verification.md) 的纯 ML-DSA-65 参数、标准版本与勘误、
[向量与校验和](../tests/vectors/document-signatures.md)及第一行的 DER、公钥指纹和分离签名。
`QGX/FILE/v1` 单独传入，公钥代次为 4，有效时刻 [10,30)。文件只含 1,048,583 个公开合成
字节，不能传入公钥、签名、路径、时刻或长度配置。遵循 [T101](101-offline-transfers.md)
所列 ADR 与工具边界。仅测试进程读写，不改变密码库的可见性。无保密性或发送者网络身份保证。

## D102.2　两遍读取

[读端](../tests/internal/file_receiver.rs)在时刻 10 开始，复用
[I82](082-bounded-file-io.md) 的读写驱动，每次最多 4,093 字节。
第一遍更新验签和摘要，完整写入仅测试进程可见的定长预算暂存区。
用额外一字节探测尾随数据。验证原文上的签名通过后必须走
[R81](081-document-readback.md) 回读，按原长度重算摘要并核对副本，
在时刻 29 向当前公钥槽重新请求许可。核对公钥代次、字节数和已知摘要后才可成功。

外来输入至多读取 1,048,584 字节。两遍合计驱动预算为 `2 × 1,048,583 + 4,096` 次，
包含中断重试、探测和刷新。第一遍只有外部读可能逐字节推进，临时内存写和第二遍读取使用
本地连续切片。内存暂存最多 1,048,583 字节，不含公钥、签名、读写缓冲、状态和测试环境。
已安装的可信运行环境、调用方超时、附加资源限制和失败时丢弃全部结果的要求同 T101。

## D102.3　验收

子进程选择 `document`，只允许一条 `QG102 document <结果>` 行。
不足和尾随为 `length`，原文等长改动的无效签名为 `signature`。
仅验签、回读、重新授权及摘要检查都成功才为 `ok`。工具异常和测试断言失败单独报错。
命令只对最后一种结果打印 P84 的一行 ASCII 及 LF。

```text
bytes=1048583 sha3-256=d9542bce32262862324917319f770b27586806d3a7260cfd2a351576182070c6
```

```sh
set -eo pipefail
export CARGO_NET_OFFLINE=true
cargo xtask document send | cargo xtask offline document
cargo test --frozen --lib tests::file_receiver::offline_document -- --exact
cargo xtask offline
```

最后一条命令对原样、缺末字节、多一字节和末字节变动分别核对结果。另用
`cargo xtask document receive` 在装有 OpenSSL 的宿主复核同一组输入。
本地内存回读不涉及外部存储的持久性或防回滚，文件系统故障另见
[F83](083-document-store.md)。应把用例及分类、清单和宿主执行检查与实现分开审查。
