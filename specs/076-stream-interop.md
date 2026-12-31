# Chapter 076　让 Python、Go 和 Rust 读写相同的五帧交易

## I76.1　输入和信任边界

从仓库根目录运行 `cargo xtask transfer-interop`，使用本地 Python 3.8+、Go 1.25+
及支持 ML-DSA 的 OpenSSL 3.5+。可用 `OPENSSL_DIR` 指定 OpenSSL 的安装前缀。沿用
[第 028 章](028-reference-replay.md)的进程边界和
[第 074 章](074-transfer-corpus.md)的[公开样本及来源](../tests/vectors/transfer-history.md)。
沿用 [第 073 章](073-signed-stream.md)的帧格式。
正文、签名、帧和中间值均为公开测试数据。只使用受信任的本机运行时、工具链和静止工作树。
Rust 驱动负责核对向量摘要、调度和判定。独立运行
[Python](../tests/interoperability/transfer_reference.py) 与
[Go](../tests/interoperability/transfer_reference.go) 参考程序时也须先确认样本来源。

两个参考程序各自按 [F01](039-transaction.md) 构造正文，核对冻结文件中的正文后，
把前三条对应的 3,309 字节签名附在各自正文末尾。向量文件恰好 51,934 字节，
读取上限为 51,935 字节。逐行检查标签、单空格分隔、LF 结尾、各字段长度与小写十六进制。
公钥在参考程序中只检查字段编码。程序无需网络或密钥操作，不调用 Rust 私有实现。

| 帧次 | 样本 | 金额 | 账户序号 | 帧首在流中的偏移 |
| ---: | --- | ---: | ---: | ---: |
| 1 | first | 1,250 | 7 | 0 |
| 2 | second | 250 | 8 | 3,427 |
| 3 | first | 1,250 | 7 | 6,854 |
| 4 | third | 500 | 9 | 10,281 |
| 5 | second | 250 | 8 | 13,708 |

金额、序号用小端 u64。长度前缀是大端 u32，固定为 `00 00 0d 5f`，
只计算 114 字节正文与 3,309 字节签名。每帧占 3,427 字节。帧间不插入换行，
不传文件里的公钥、标签、十六进制文本或验签上下文。接收方不得按来路长度分配内存。
这里保留了两次重复交付。[第 075 章](075-transfer-history.md)恢复时使用的三帧
只包含首次入账的交易，不能直接拿来核对五次交付。

## I76.2　两种模式

参考进程只接受一个模式参数。使用阻塞的有限二进制文件或管道，写端必须关闭。

- `emit` 向重定向的标准输出写 17,135 字节。拒绝向终端输出二进制帧。
- `check` 从标准输入收齐五帧，核对每个长度、正文与签名，再读一个字节确认 EOF。
  空输入、错长、截断、错序、内容不符或尾随数据均退出 2，标准输出和标准错误为空。
  确认全部字节符合后才输出 ASCII `frames=5 bytes=17135` 加 LF，退出 0。
- 参数错误、向量载入失败或 I/O 错误退出 1。外部运行时异常、信号终止和写出失败
  另按执行故障处理。写出失败可能已有部分输出，调用者必须同时核对双方的退出状态。
  宿主负责限制进程运行时间，文件长度上限不能保证管道在指定时间内关闭。

## I76.3　交叉复核

复核输入文件 SHA-256 为 `110dcf39cd386b7798e3eab6e21e87c58ae66acd40cf7dde9d3f0829eba617c1`。
按表中顺序直接取样本的正文与签名，手工添加固定头后用 OpenSSL 3.5.9 求 SHA-256，
完整五帧得到 `c43be94ddf2b3838b255a431ee9e5f2c3b62f805e0b95047fed409d45f5988d9`。

```sh
awk 'NR==2 {a=$2 $3} NR==3 {b=$2 $3} NR==4 {c=$2 $3}
     END {h="00000d5f"; printf "%s", h a h b h a h c h b}' \
  tests/vectors/transfer-history.txt | xxd -r -p | openssl dgst -sha256
```

Python 3.8+ 使用隔离模式，Go 1.25+ 使用本地工具链，均只需标准库。
下面的命令依次核对 Python 写入和 Go 读取、Go 写入和 Python 读取。

```sh
set -e
out=$(mktemp -d)
GOTOOLCHAIN=local GOWORK=off GOPROXY=off go build -trimpath \
  -o "$out/transfer-go" tests/interoperability/transfer_reference.go
python3 -I tests/interoperability/transfer_reference.py emit > "$out/python.bin"
"$out/transfer-go" check < "$out/python.bin"
"$out/transfer-go" emit > "$out/go.bin"
python3 -I tests/interoperability/transfer_reference.py check < "$out/go.bin"
cmp "$out/python.bin" "$out/go.bin"
```

上述检查只说明输入与固定流相同。实际复核签名与账户状态时，
按 [H74.2](074-transfer-corpus.md) 使用 `cargo xtask transfer receive`。

[Rust 驱动](../xtask/src/transfer_interop.rs)首先精确执行
`tests::transfer_history_cases::five_frames_keep_old_receipts`。随后核对 Rust 编码
的五帧摘要。三个写入方各生成一份流，逐字节比较，再分别交给 Rust、Python 和 Go，
共九组写入和读取组合。Rust 宿主使用外部 OpenSSL 验签并核对五次回执，要求三次首次入账、
两次重复交付和最终状态 `[0, 2300, 10]`。Python 和 Go 只核对原始字节。

向 Rust、Python、Go 分别送入短头、短负载、超长声明、交换前两帧、改金额、改第三帧重试签名、
缺整帧和尾随字节。三端必须分别拒绝八种输入，失败时无成功报告。Rust 对两处篡改要求
OpenSSL 确实报告签名无效，错序须为序号超前，其余核对读取错误或边界。Python 与 Go
按 I76.2 拒绝。参考进程的标准输出最多读取期望
长度再加一个字节。运行时诊断、程序启动失败或退出状态异常不得计为正常拒绝。
任意人都可以复制样本。字节匹配无法证明发送者身份、链路加密或资产到账。
按 [ADR 0005](../docs/adr/0005-language-bindings.md)，语言绑定需要另行通过真实安装产物验收。

[第 101 章](101-offline-transfers.md)起，保留上述九种配对和八种错误判定，
另把各写端实际输出和八份异常流交给隔离构建的 Rust 核心测试逐一核对。
这条附加路径使用独立 Rust 验签，不改变 Python 和 Go 的运行方式。
