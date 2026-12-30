# Chapter 038　离线交付文件，验签通过后还要检查什么

一份文件用移动存储介质送到另一台机器。收件人有两个问题。谁签过收到的
这些字节？自己的密钥能否解开这份文件？把同一份签名正确的密文交给另一位
收件人，两个问题就会得到不同的答案。

本实验在一台机器上用 OpenSSL 模拟双方，全程无需联网。只在两端之间传递
`packet.der` 和 `packet.sig`。实验假定双方预先通过可信渠道核对了对方的公开材料。

| 文件 | 使用者 | 用途 |
| --- | --- | --- |
| `bob.crt` | 发送方 | 认定为 Bob 的收件证书。OpenSSL 生成随机内容密钥，用 AES-256-GCM 加密文件，用证书中的 RSA 公钥以 OAEP 方式保护内容密钥 |
| `packet.der` | 双方 | CMS 的 `AuthEnvelopedData` 信封，包含收件人信息、加密内容与认证标签 |
| `packet.sig` | 接收方 | 对整个 `packet.der` 的独立 ML-DSA-65 签名。签名和验证使用同一个上下文 `qg-file-lab` |
| `sender.pub` | 接收方 | 本地预先认可的签名公钥。不能只因公钥与文件一起送到就信任它 |

这里的**签名使用后量子算法**。收件人使用的 RSA-3072 是传统公钥算法，
整个流程不能提供后量子保密性。加密格式与算法参数可对照
[RFC 5083 §2](https://www.rfc-editor.org/rfc/rfc5083.html#section-2)、
[RFC 5084 §3.2](https://www.rfc-editor.org/rfc/rfc5084.html#section-3.2)
和 [OpenSSL CMS 命令](https://docs.openssl.org/3.5/man1/openssl-cms/)。
签名使用 [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) 的纯 ML-DSA，
直接把信封字节交给 [pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)。
这对应[第十章](../../specs/010-mldsa-format.md)的消息与上下文约定。

## 运行一次完整实验

使用 Bash 和 OpenSSL 3.5.9。先确认 `openssl version` 指向这个版本。
下面的 22 字节合成文件中间有一个零字节，结尾是 CR 和 LF。`-binary`
使 CMS 原样处理这些字节。脚本每次在系统临时目录内新建私有目录，
只给本次实验生成一次性测试凭据。不要传入个人证书、真实私钥或敏感文件。

```bash
bash <<'QGENESIS'
set -eu
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/qg-file.XXXXXXXX")
cd "$work"
trap 'rm -f sender.key bob.key other.key candidate.tmp' EXIT

# 三个角色。私钥始终留在临时目录。
printf 'QGenesis\000file sample\r\n' > input.bin
openssl genpkey -algorithm ML-DSA-65 -out sender.key
openssl pkey -in sender.key -pubout -out sender.pub
for name in bob other
do
    openssl req -new -x509 -newkey rsa:3072 -noenc -quiet -days 1 \
        -subj "/CN=lab-$name" -addext 'basicConstraints=critical,CA:FALSE' \
        -addext 'keyUsage=critical,keyEncipherment' \
        -keyout "$name.key" -out "$name.crt"
done

# 发送方先加密，再签署信封的全部字节。
openssl cms -encrypt -binary -aes-256-gcm -outform DER \
    -in input.bin -out packet.der -recip bob.crt \
    -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 \
    -keyopt rsa_mgf1_md:sha256
openssl pkeyutl -sign -rawin -inkey sender.key -in packet.der \
    -pkeyopt context-string:qg-file-lab -out packet.sig

# 只有两道检查都通过，才能把临时文件移到交付位置。
receive_file() {
    openssl pkeyutl -verify -rawin -pubin -inkey sender.pub -in "$1" \
        -pkeyopt "context-string:$2" -sigfile packet.sig || {
        test "$?" -eq 1 || return 22
        return 20
    }
    openssl cms -decrypt -binary -inform DER -in "$1" \
        -recip "$3.crt" -inkey "$3.key" -out candidate.tmp || {
        code=$?
        rm -f candidate.tmp || return 22
        test "$code" -eq 4 || return 22
        return 21
    }
    mv candidate.tmp "$4" || return 22
}

receive_file packet.der qg-file-lab bob accepted.bin
cmp input.bin accepted.bin
wc -c input.bin packet.der packet.sig accepted.bin
openssl dgst -sha256 input.bin accepted.bin

# 每个反例都必须在预期阶段停止，并且没有生成交付文件。
expect_rejection() {
    status=0
    receive_file "$1" "$2" "$3" rejected.bin || status=$?
    printf '%s %s %s -> %d\n' "$1" "$2" "$3" "$status"
    test "$status" -eq "$4"
    test ! -e rejected.bin
    test ! -e candidate.tmp
}

cp packet.der changed.der
printf '\000' >> changed.der
expect_rejection changed.der qg-file-lab bob 20
expect_rejection packet.der qg-file-alt bob 20
expect_rejection packet.der qg-file-lab other 21
printf 'PASS\n'
QGENESIS
```

## 如何读结果

| 输入 | 验签 | 解密 | 交付 |
| --- | --- | --- | --- |
| Bob、原件、原上下文 | 成功 | 成功 | `accepted.bin` 与原件逐字节一致 |
| 信封末尾多一个 `00` 字节 | 失败 | 未调用 | 无 |
| 只把上下文末尾的 `lab` 换成 `alt` | 失败 | 未调用 | 无 |
| 原件与原上下文，收件人换成 other | 成功 | 失败 | 无 |

正常样本的 `cmp` 返回 0，签名为 3,309 字节。原文件和恢复文件的 SHA-256 都是
`709598911f1ae68404787cfc07893fb3aaf185fbc69060a8f68158e5ab9a11b2`。
每次生成的凭据、密文和签名字节可以不同。反例会输出诊断信息。
在本次测试中，验签失败与解密失败的 OpenSSL 退出码分别为 1 和 4。
脚本用 20、21 标出这两个阶段，遇到其他退出码、临时文件清理或改名失败时返回 22。
出现文件找不到、算法不可用等环境错误时应中止排查。只有正常样本通过、
三个反例依次得到 20、20、21，且检查不到失败输出时，脚本才打印 `PASS`。

## 交付边界

即使临时输出已有内容，也要等解密命令成功退出。接收端先把同一份输入保存在
私有目录，验签和解密之间不允许替换文件。解密只写临时路径，失败就丢弃，
成功才在同一目录改名。这里的 `cmp` 是实验者额外做的对照，真实收件人无需持有原文。

实验使用自签收件证书，未建立证书颁发、撤销或身份核验体系。签名覆盖信封字节
和上下文，不涵盖文件名，也不阻止同一份信封被重复投递。此处只处理脚本生成的
固定小样本，未实现任意来件的大小限制、算法准入或重放记录。

[`-noenc`](https://docs.openssl.org/3.5/man1/openssl-req/) 使临时私钥文件不受口令保护。
脚本正常退出时删除测试私钥和临时输出，无法保证异常断电后的清理或介质擦除。
所有密码运算由外部 OpenSSL 完成，凭据不会交给 Rust 核心。这次功能实验不能替代
[秘密数据处理评审](../adr/0004-secret-handling.md)和[发布审查](../../SECURITY.md)。
