# Chapter 050　用 OpenSSL 复核三把 ML-KEM 封装公钥

从仓库根目录运行 `cargo xtask kem-interop`。按 [ADR 0003](../docs/adr/0003-rust-verification.md)
和 [0006](../docs/adr/0006-offline-and-transport.md)，[宿主工具](../xtask/src/kem_interop.rs)
只重放公开、非敏感的冻结数据。不接受外部密钥、证书或文件路径，不生成密钥或调用封装、
解封装。核心测试不需要 OpenSSL。仅在受信任的本机工具链、提供程序和静止仓库上运行。

## I50.1　输入

沿用 [021](021-mlkem-encapsulation.md) 的 FIPS 203 版本及勘误口径和
[047](047-mlkem-spki.md) 的 RFC 9935 编码规则。[冻结输入及三条 DER 前缀](../tests/vectors/mlkem-exchange.md)
来自 OpenSSL 3.5.9，`mlkem-exchange.txt` 长 19209 字节，SHA-256 为
`071f57dd79915e4f3afeafe5c61207a6f7e752846884cdaf1414f727ee2ee5e1`。
校验向量清单，核对 512、768、1024 三行的顺序、五列、单个空格、小写十六进制和 LF。
每行的裸 ek、H(ek)、密文、公开 XOF 输出依次按下表检查字节数。后两项只检查格式。

| ML-KEM | ek | H(ek) | 密文 | XOF | SPKI |
| --- | ---: | ---: | ---: | ---: | ---: |
| 512 | 800 | 32 | 768 | 840 | 822 |
| 768 | 1184 | 32 | 1088 | 840 | 1206 |
| 1024 | 1568 | 32 | 1568 | 840 | 1590 |

## I50.2　两个实现分别对照公开答案

先精确运行核心的 SPKI 测试，核对 Rust 读入、导出和 H(ek)。宿主工具另从记录的
22 字节常量前缀和 ek 拼出同一份规范 DER。每组分别运行以下固定命令。

1. 对整份 DER 运行 [`openssl pkey -pubin -inform DER -pubcheck -noout`](https://docs.openssl.org/3.5/man1/openssl-pkey/)。
   要求输出 `Key is valid` 和一个 LF。这是此命令验证的 CLI 输出约定。
2. 对整份 DER 运行 `openssl pkey -pubin -inform DER -pubout -outform DER`。
   对照输入的完整 DER，不跳过任何字节。
3. 只对裸 ek 运行 [`openssl dgst -sha3-256 -binary`](https://docs.openssl.org/3.5/man1/openssl-dgst/)。
   比较所有 32 个字节。包含公钥末尾的 ρ，不包含 DER 头。

## I50.3　资源、失败与复核

使用支持 [ML-KEM](https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/) 的 OpenSSL 3.5
或更高版本。设置 `OPENSSL_DIR` 时使用该前缀下的 `bin/openssl`，未设置时从 PATH 查找。
先运行 `openssl version`。仅执行受信任的本地二进制，不自动下载或切换程序。
每次用独立临时目录中的文件作为标准输入，避免双向管道阻塞。每项标准输出最多读
预期上限加一字节，版本行上限 512 字节。要求退出码 0 和完整匹配的结果。
启动错误、进程失败、版本不符、输出缺失、多余或不一致都使整次检查非零退出。
在三组均通过后才输出外部检查摘要。进程运行时长及其内部资源由宿主控制。

执行 `cargo test --manifest-path xtask/Cargo.toml --frozen kem_interop::tests` 可离线
检查输入和结果判定，涵盖错行、长度和编码错误、异常退出与内容不符。
两条路径共同核对固定样本，不能证明任意证书可信、双方建立共享秘密、实现通过安全审查
或已满足发布条件。
