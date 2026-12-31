# 同一把公钥下的七份交易正文

[公开样本](transfer-history.txt)用于 [H74](../../specs/074-transfer-corpus.md)、
[H75](../../specs/075-transfer-history.md) 和 [I76](../../specs/076-stream-interop.md)。
它与[原来 30 份签名](transfer-signatures.md)的第一笔正文相同，签名者是另一个一次性测试身份。
样本全部是合成数据，不属于 NIST 向量或真实交易。

## 独立来源

OpenSSL 3.5.9 默认提供程序，平台 `darwin64-arm64-cc`。
在私有临时目录中由外部 `openssl genpkey -algorithm ML-DSA-65` 创建一把一次性测试密钥。
只让外部 OpenSSL 读取临时私钥文件，目录权限 0700，umask 077，生成结束后删除。
使用 `openssl pkey -pubout -outform DER` 导出公钥。每份正文以
[`pkeyutl -sign -rawin`](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
及 `-pkeyopt context-string:QGX/TX/v1` 在默认随机化模式签署，并以同一上下文逐份验签。
没有调用待测代码构造输入、摘要或签名。重新创建密钥会得到不同的字节，日常验收只复核冻结文件。

手工构造每份正文时写入十六进制 `0100`、32 个 `11`、32 个 `22`、32 个 `33`。
最后一行的收款方首字节换为 `44`。随后写入下表中金额的两个低字节及六个零字节，
再写入序号的低字节及七个零字节。无帧头或其他前缀。各列均为十六进制字节。

| 行号 | 标签 | 金额低两字节 | 序号低字节 |
| ---: | --- | --- | --- |
| 2 | first | e2 04 | 07 |
| 3 | second | fa 00 | 08 |
| 4 | third | f4 01 | 09 |
| 5 | conflict | e3 04 | 07 |
| 6 | overdraft | ef 02 | 08 |
| 7 | zero | 00 00 | 08 |
| 8 | route | fa 00 | 08 |

第一行保存 1,974 字节 DER 的小写十六进制。其余七行按表中顺序逐行保存
`标签 正文十六进制 签名十六进制`，使用单空格分隔，末尾均为 LF。
正文和签名分别为 114 字节与 3,309 字节。整个文件 51,934 字节。

| 对象 | 摘要 |
| --- | --- |
| 文件 SHA-256 | `110dcf39cd386b7798e3eab6e21e87c58ae66acd40cf7dde9d3f0829eba617c1` |
| DER SHA-256 | `74bfbb931f2ecf85b34d60cac083ee572d7d79b0c40c4fa06d0bd01ce3e2a23b` |
| DER SHA3-256，固定身份 | `bf56604e0b7beb4a69660982f458dcc0820de8b0f66546296b258bbb7e3b435d` |
| 首笔正文 SHA-256 | `1969e71c7a79842b396d6db3eec41ef44c9c50ef9307d70c3403f587f6a1da68` |
| 五帧 SHA-256 | `c43be94ddf2b3838b255a431ee9e5f2c3b62f805e0b95047fed409d45f5988d9` |

## 只用公开材料复核

在仓库根目录使用支持纯 ML-DSA-65 的 OpenSSL 3.5 或更高版本，先对照上表的两个文件指纹。
七个命令结果都应为签名有效，其中四个有意违反业务约束。
独立核对三笔成功记录的恢复摘要见 [H75.3](../../specs/075-transfer-history.md)。

```sh
set -e
samples=tests/vectors/transfer-history.txt
dir=$(mktemp -d)
openssl dgst -sha256 "$samples"
head -1 "$samples" | xxd -r -p > "$dir/pk.der"
openssl dgst -sha3-256 "$dir/pk.der"
for index in 2 3 4 5 6 7 8
do
  awk -v n="$index" 'NR==n {print $2}' "$samples" | xxd -r -p > "$dir/body"
  awk -v n="$index" 'NR==n {print $3}' "$samples" | xxd -r -p > "$dir/sig"
  openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$dir/pk.der" \
    -in "$dir/body" -sigfile "$dir/sig" -pkeyopt context-string:QGX/TX/v1
done
cargo xtask transfer corpus
```

Rust 测试使用同一份公钥验证每一份原件及所有 42 个错配组合，另测七个错误上下文。
OpenSSL 复核对每个签名轮流替换成下一条正文，最后一条换回第一条，另测七个错误上下文。
仓库内摘要与预置测试指纹仅适用于受信任的代码副本，不能用于识别真实付款人。
