# Chapter 027　Python 的 bytes、Go 的空切片与 SHA3-256

[第 025 章](025-sha3-256-candidate.md)记录 FIPS 202 的版本、勘误、
241 组公开向量的来源与摘要。本章只向独立参考进程传递非敏感的完整字节串。
消息、传输帧、临时状态和输出都按公开数据处理。按 [ADR 0005](../docs/adr/0005-language-bindings.md)，
参考程序各自调用标准库，不加载 QGenesis 的 Rust 代码。外部绑定的验收另见
[I01–I04](bindings/sha3-256.md)。

## L27.1　参考调用的参数与返回值

| 语言 | 输入 | 调用 | 输出 |
| --- | --- | --- | --- |
| [Python](../tests/interoperability/python_reference.py) | `bytes`，可以为空 | [hashlib.sha3_256(data).digest()](https://docs.python.org/3/library/hashlib.html#hashlib.sha3_256) | 32 字节的 `bytes` |
| [Go](../tests/interoperability/go_reference.go) | `[]byte`，可以为 nil | [sha3.Sum256(data)](https://pkg.go.dev/crypto/sha3#Sum256) | 按值返回 `[32]byte` |

Python 示例的 `sha3_256` 在调用 hashlib 前检查类型。传入 `"abc"`、`bytearray`、
`memoryview` 或 `None` 都抛出 `TypeError`，即使个别对象能被 hashlib 直接接受。
必须由调用者明确文本编码。Go 的 `[]byte(nil)` 和 `[]byte{}` 长度都为 0，
计算同一个空消息摘要。`[]byte{0}` 长度为 1，零字节参与散列。
程序只读取传入的字节，按原顺序保留其中的零。不添加换行、终止符或额外填充。

## L27.2　进程之间传递什么

输入采用阻塞的二进制文件或管道。每帧先读 4 字节无符号大端长度，再按字节读完整条消息。
只有消息进入散列。长度为零的帧仍须输出 32 字节摘要，空输入流则没有任何结果。
每帧最多 13,836 字节消息，每批最多 241 帧。这两个限制来自冻结向量，
只约束本实验。检查长度后才读取正文，逐帧处理，不保留整批消息。
输出按顺序直接拼接原始摘要，不加长度、分隔符或换行。第 i 份摘要占
`[32i, 32(i+1))` 字节，i 从 0 开始。最多输出 7,712 字节。

Python 使用[带缓冲的二进制读取](https://docs.python.org/3/library/io.html#io.BufferedIOBase.read)，
按头和正文各自的长度收齐字节。Go 的 [io.ReadFull](https://pkg.go.dev/io#ReadFull)
在一个字节都没读到时返回 EOF，已收到一部分才结束则返回 ErrUnexpectedEOF。
若刚读完长度 3，此时的 EOF 表示三个正文字节全部缺失，不能把它当作批次结束。

| 结束情形 | 进程退出码 | 调用方处理 |
| --- | --- | --- |
| 在帧间遇到 EOF，包括空输入流 | 0 | 继续核对摘要数量及每条内容 |
| 头或正文缺失部分字节、缺失整个非空正文、长度或帧数超限 | 2 | 错误帧没有输出，先前完整帧可能已有输出，废弃整批 |
| 其他读写、启动或执行故障 | 其他非零或异常终止 | 废弃整批，单独记录故障 |

例如连续写入 `00 00 00 00` 和 `00 00 00 03 61 62 63` 是两帧，分别对空消息和
`abc` 求摘要。输入一共 11 字节，输出一共 64 字节。若末尾少了 `63`，
第一帧仍可能已输出 32 字节，第二帧不得用 `ab` 代替 `abc`。
传入完整冻结批次时，消息共 715,449 字节，加上 964 字节的长度字段共 716,413 字节。

从仓库根目录运行以下示例。需有 Python 3.11、Go 1.25 和 `xxd` 或兼容工具。
Go 用构建好的程序接收输入，以便区分构建失败和程序自己的退出码。

```sh
printf '0000000000000003616263' | xxd -r -p | python3 -I tests/interoperability/python_reference.py | xxd -p -c 32
mkdir -p target
GOTOOLCHAIN=local GOPROXY=off go build -o target/go-reference tests/interoperability/go_reference.go
printf '0000000000000003616263' | xxd -r -p | target/go-reference | xxd -p -c 32
```

两个示例各打印下面两行。十六进制转换只用于展示，管道末端的显示工具不能代替
Rust 驱动对退出码、输出长度和全部字节的检查。

```text
a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532
```

## L27.3　实际语言绑定另需确认的行为

Python 绑定按草案通过 [PyO3 的 PyBytes](https://docs.rs/pyo3/latest/pyo3/types/trait.PyBytesMethods.html)
同步只读借用，调用结束不保留引用，返回独立的 32 字节对象。类型错误先于计算，
结果分配失败时传播异常，不交付部分结果。安装实际 wheel 后逐项复核类型与生命周期。

Go 绑定采用 `([32]byte, error)`。长度为零时向 C 传入空指针和零长度，禁止访问
`data[0]`。非空时按 [cgo 指针规则](https://pkg.go.dev/cmd/cgo#hdr-Passing_pointers)
只在同步调用期间借出字节区。状态 0 返回摘要和 nil。任何非零状态，包括未知状态，
都返回全零数组和保留原始状态码的非空错误。调用方先检查错误，禁止消费错误路径的数组。
验收时以独立替身注入错误状态，并用实际链接产物复核成功路径。缺少约定的 C 符号时
应报告链接或加载失败，不能回退到 Go 的参考算法。

两个参考进程只能看见编码后的字节。帧头无法区分来自 nil 还是非 nil 的空切片，
也无法传输 Python 对象类型或验证 C 错误映射。进程退出码 2 仅指这里的帧错误，
与 [C ABI 的状态码](bindings/sha3-256.md) 分开解释。
