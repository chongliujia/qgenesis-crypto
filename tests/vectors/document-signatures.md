# Chapter 080　公开文件的分离签名

[document-signatures.txt](document-signatures.txt) 是本项目用独立 OpenSSL 生成的合成样本。
不含私钥或真实业务数据。固定 85,459 字节，SHA-256 为
`89f0531182a2c8cfa514d7afacb4442ca9a1f061a79b95f339b6da00a50b8a67`。
每行四个 ASCII 字段，以一个空格分隔，行尾 LF，按表中顺序。
后两列为完整 DER SubjectPublicKeyInfo 和分离签名的小写十六进制，不带长度头或前缀。

| 算法 | 文件 | DER 字节数 | 签名字节数 | 完整 DER 的 SHA3-256 |
| --- | --- | ---: | ---: | --- |
| ML-DSA-65 | message | 1974 | 3309 | `76fb468d2aa578a7f502a3adc0a703526416df681d82d5badf7472246a604552` |
| SLH-DSA-SHA2-128s | message | 50 | 7856 | `cc737c57f545373e087222c7dbd02d786afa9edbc55b819beb6ced7946649f47` |
| SLH-DSA-SHA2-192s | message | 66 | 16224 | `709aee7b685bf12718483f52daadc26958815cf922cd627f67a4410ebb10fd75` |
| SLH-DSA-SHAKE-128s | message | 50 | 7856 | `4c74269068e528c920134cf32cf315054a2640e5b898e14b3eff6461ce3c5e96` |
| ML-DSA-65 | empty | 1974 | 3309 | `344a367e16f939a2553d83b89d4a3cacb0712d1dd5ce08df872377d1a8a364d2` |

## 输入与产生方式

四个长文件样本使用同一份原文。依次写入 0 至 262144（含两端）的四字节小端表示，
末尾再加 `00 e2 ff`，共 1,048,583 字节。无文本转换、换行或额外长度字段。
第五份原文是零字节文件。所有样本使用纯签名模式，原文和上下文分开提交。
上下文为 11 个 ASCII 字节 `QGX/FILE/v1`。原文摘要只用于复核文件。

| 文件 | 算法 | 摘要 |
| --- | --- | --- |
| message | SHA-256 | `191aec141366d5dff9b94af432a5caba7729f7d068a982876f32ffe74d89c3f5` |
| message | SHA3-256 | `d9542bce32262862324917319f770b27586806d3a7260cfd2a351576182070c6` |
| empty | SHA3-256 | `a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a` |

生成使用 macOS arm64 上的 OpenSSL 默认提供程序，前四行为 3.5.9，末行为 4.1.0。
每行由 `genpkey` 创建独立的一次性测试密钥，`pkey -pubout -outform DER` 导出公钥，
[`pkeyutl`](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/) 使用
`-sign -rawin`、原文文件、默认随机化与 `-pkeyopt context-string:QGX/FILE/v1`。
每份结果均由同一版本先用导出的公钥验签，再导入。临时私钥已经删除。
重新签名不会得到相同字节。复核只读取冻结的公开材料，不重新生成签名。

## 独立复核

从仓库根目录运行 `cargo xtask document-interop`。要用指定安装目录，
设置 `OPENSSL_DIR`。完整复核使用 OpenSSL 4.1.0，包含空文件在内的五次成功和
十次拒绝均须成立。实测 3.5.9 的 `pkeyutl` 在零字节普通文件上执行失败，
不能据此判为签名无效。原文须用普通文件传入。

也可以在仓库根目录用本机 OpenSSL 4.1.0 直接复核第一个样本。临时目录只存公开数据。

```sh
dir=$(mktemp -d)
file=tests/vectors/document-signatures.txt
perl -e 'binmode STDOUT; print pack("V*",0..262144),"\x00\xe2\xff"' > "$dir/message"
awk 'NR == 1 { print $3 }' "$file" | xxd -r -p > "$dir/key.der"
awk 'NR == 1 { print $4 }' "$file" | xxd -r -p > "$dir/sig"
openssl dgst -sha256 "$dir/message"
openssl dgst -sha3-256 "$dir/message" "$dir/key.der"
openssl pkeyutl -verify -rawin -pubin -inkey "$dir/key.der" -keyform DER \
  -in "$dir/message" -sigfile "$dir/sig" -pkeyopt context-string:QGX/FILE/v1
```

[核心测试](../internal/document_verification.rs)按字节位置重建输入，复用小缓冲，
依次以 4093、63、129、135 字节为上限。两套实现均复核改动末字节、空文件增加一个零字节、
用途末尾改为 `2` 的结果。覆盖 [D80.2–4](../../specs/080-document-verification.md)。
