# Chapter 021–022　外部 ML-KEM 公开样本

[mlkem-exchange.txt](mlkem-exchange.txt) 的 SHA-256 为
`071f57dd79915e4f3afeafe5c61207a6f7e752846884cdaf1414f727ee2ee5e1`。
数据来自本地 OpenSSL 3.5.9 的一次独立运行。三行依次为 512、768、1024。
每行先写十进制参数名，再依次写裸 ek、H(ek)、c、公开 SHAKE128 输出。
后四列为小写十六进制，单个 ASCII 空格分隔，无表头，以 LF 结行。
不含任何共享秘密、解封装密钥、生成种子或其摘要。禁止用被测库更新答案。

## 外部实验的输入与提取

遵循 [ADR 0006](../../docs/adr/0006-offline-and-transport.md)，在隔离目录
以 `umask 077` 生成一次性测试凭据。使用
[OpenSSL 的 KEM 操作](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
和 [RFC 9935 的公钥标识与封装](https://www.rfc-editor.org/rfc/rfc9935.html)。
下列为 768 组的操作记录。每次重新生成的字节会不同。离线测试直接读取冻结文件，
无需创建密钥或调用 OpenSSL。

```sh
openssl genpkey -algorithm ML-KEM-768 -out private.pem
openssl pkey -in private.pem -pubout -outform DER -out public.der
openssl pkeyutl -encap -inkey public.der -pubin -keyform DER -out ct -secret sender.bin
openssl pkeyutl -decap -inkey private.pem -in ct -secret receiver.bin
cmp -s sender.bin receiver.bin
```

每组独立核对整个 SubjectPublicKeyInfo 长度以及下表的完整 DER 前缀，包括
BIT STRING 开头的未用位计数 0。只有这三份特定编码通过该检查后，才取余下字节。
不可对任意 DER 直接跳过 22 字节。

| 参数 | DER 字节 | 22 字节前缀 | ek / c 字节 |
| --- | ---: | --- | --- |
| 512 | 822 | `30820332300b06096086480165030404010382032100` | 800 / 768 |
| 768 | 1206 | `308204b2300b0609608648016503040402038204a100` | 1184 / 1088 |
| 1024 | 1590 | `30820632300b06096086480165030404030382062100` | 1568 / 1568 |

对裸 ek 调用 `openssl dgst -sha3-256 -binary`。从末尾的 32 字节 ρ 出发，
附加两个原始字节 00、01，调用 `openssl dgst -shake128 -xoflen 840 -binary`。
保留 840 字节以覆盖 280 次三字节读取，实际取得 256 项后即停止取样。
对应 [K21.2、K21.4](../../specs/021-mlkem-encapsulation.md) 的 Âᵀ[0,1]。

## 交付、变更与复核

三组各自完成一次生成和封装。原密文解封装的结果与发送端逐字节相同，均为 32 字节。
对各自 c 的首字节异或 1，保持总长度。用同一把测试密钥重复解封装该输入两次，
每次退出 0，得到两个相同的 32 字节结果，均与发送端不同。另取 c 去掉末字节、
c 追加 00，六次独立操作均退出 1 且未交付结果。仅比较临时文件的长度和相等性，
结束时移除凭据和共享秘密文件，不声称物理擦除。该观察不能独立证明内部选择的
具体值、时序或故障行为。

[核心测试](../internal/mlkem_exchange.rs)只核对公开数据。逐位读取独立 XOF 输出，
检验全部 256 个转置项坐标值。对 c 与同样改一位的副本分别解包、解压、压缩和重编码，
要求各自原样返回。另用独立余数和逐位模型及错误输出哨兵检验
[K22.1、K22.3](../../specs/022-mlkem-decapsulation.md)。
运行 `cargo test --frozen --lib poly::ntt::exchange_tests`。
