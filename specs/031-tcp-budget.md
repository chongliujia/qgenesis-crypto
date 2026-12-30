# Chapter 031　从 TLS 记录长度估算 TCP 数据段数

在仓库根目录运行[宿主端工具](../xtask/src/wire.rs)。只输入公开的长度和 IP
版本，不读取消息、公钥或私钥，也不联网、加密或抓包。结果是指定假设下的
理想下界。按 [ADR 0003](../docs/adr/0003-rust-verification.md) 保持工具与核心库隔离。

```sh
cargo xtask wire ipv4 1500 0 3309
cargo xtask wire ipv6 1500 12 16385
```

## W01　四个必填参数

| 位置 | 输入约束 |
| --- | --- |
| 1 | `ipv4` 或 `ipv6`，小写 |
| 2 | 路径 MTU，按 IP 包总字节数计。IPv4 取 68–65,535，IPv6 取 1,280–65,535。统一上限是本例的模型范围 |
| 3 | 每个数据段 TCP 选项及其填充的总字节数，取 0 至 40 的 4 的倍数。扣除全部首部后必须至少能放 1 字节 |
| 4 | 应用数据总字节数，0 至 `u64::MAX`。0 表示本次不发数据，也不主动发送空记录 |

数字只接受 1 至 20 个 ASCII 十进制数字，无正负号。参数缺失、多余、格式
错误、越界或净荷不足时返回错误，进程以非零状态退出，不输出估算结果。

## W02　先算 TLS 字节流，再按 TCP 净荷分段

假设连接已建立，采用 TLS 1.3 AES-GCM。每条记录尽量装满 16,384 字节应用数据。
不加内层填充，不使用更小的协商记录上限。每条增加 5 字节外层首部、1 字节
内层内容类型和 16 字节认证标签。见 [RFC 9846 §5.1–5.2](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.1)
和 [RFC 5116 §5.1–5.2](https://www.rfc-editor.org/rfc/rfc5116.html#section-5.1)。
[RFC 9846 §5.4](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.4) 允许发送内容为空的
应用记录。本例的零字节输入约定排除了这种额外流量。

假设无 IPv4 选项、IPv6 扩展首部或 IP 分片，对端通告的 MSS 不再缩小可用空间。
IPv4、IPv6 基本首部分别占 20、40 字节，TCP 固定首部占 20 字节。TCP 选项
占用本段的可用空间，计算出的净荷上限与握手中通告的 MSS 有区别。见
[RFC 791 §3](https://www.rfc-editor.org/rfc/rfc791.html#section-3.1)、
[RFC 8200 §5](https://www.rfc-editor.org/rfc/rfc8200.html#section-5)、
[RFC 8200 §8.3](https://www.rfc-editor.org/rfc/rfc8200.html#section-8.3)、
[RFC 9293 §3.1](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.1)
和 [RFC 9293 §3.7.4](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.7.4)。

```text
R = ceil(应用字节数 / 16384)
T = 应用字节数 + 22 × R
P = MTU − IP 首部字节数 − 20 − TCP 选项及填充字节数
S = ceil(T / P)
L = T − (S − 1) × P   当 S > 0 时
L = 0                 当 S = 0 时
```

输出依次为 TLS 记录数 R、TLS 流字节数 T、每段 TCP 净荷上限 P、最少数据段数 S
和末段净荷字节数 L。整除时最后一段也是满段。多条 TLS 记录连成一个字节流，
同一 TCP 段可以跨记录边界。实际分段还受应用写入、拥塞控制、卸载和重传等
影响。这里不计握手、ACK、重传、链路层流量或业务封装。

## W03　资源与验收

计算使用 `u128`。记录数最大为 2⁵⁰，流长度小于 2⁶⁵。通过长度校验后只做
固定次数的整数运算，不按消息长度分配空间或逐段循环。上界测试只验证整数计算，
不表示一条真实 TLS 连接可以忽略密钥使用限制。

以[第十章](010-mldsa-format.md)中 3,309 字节的 ML-DSA-65 裸签名作为全部应用
数据，第一条命令计算出 3,331 字节，理想分段为 `1460 + 1460 + 411`。
第二条命令中 16,385 字节需要两条记录，共 16,429 字节，每段最多 1,428 字节，
最少 12 段，末段为 721 字节。

运行 `cargo test --manifest-path xtask/Cargo.toml --frozen wire::tests`。
验收覆盖两种 IP 版本、TCP 选项、空输入、完整段与多一字节、记录边界两侧、
最大整数及所有拒绝分支。另按 [ADR 0003](../docs/adr/0003-rust-verification.md)
单独评审断言和必需测试清单。
