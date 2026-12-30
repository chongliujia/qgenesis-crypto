# 同一条管理指令换一把验签公钥会怎样

第 059 章用[第二把管理公钥和两份签名](mlkem-admin.txt)复核管理员换钥。
两把公钥都采用 ML-DSA-65，都使用十字节 ASCII 上下文 `QGX/DIR/v1`。
在同一条指令上，两位签发者各有一份有效签名。换掉验签公钥后，即使指令、
算法和上下文都保持不变，原签名也应被拒绝。

这里有两种换钥。指令 A → B 更换的是收件人的 ML-KEM-768 封装公钥。
本实验改变的是谁为这条指令签名。管理员验签公钥应由应用独立选定，
见 [K40–K41](../../specs/040-verification-keys.md) 和
[U56.1](../../specs/056-signed-updates.md)。本组样本只检验签名与公钥的对应关系。
哪把公钥当前获准管理哪个收件人，仍取决于[本地授权和状态](../../specs/059-directory-admin.md)。

## 正文和签名的来源

第一把验签公钥和原始签名见[第 056 章样本说明](mlkem-updates.md)。
从 [mlkem-updates.txt](mlkem-updates.txt) 第 2、3 行各取第一列，
把十六进制解码成原始字节，不加入空格或换行。原文件的 SHA-256 为
`6679002b9459e3c0916df978bdf81aee3feb5c08d6aab6f2d6e2a93687ab82a4`。

| 原文件行号 | 指令 | 正文字节数 | 正文 SHA-256 |
| ---: | --- | ---: | --- |
| 2 | A → B | 109 | `477c3954eb8adb2627267fb44e139c34b35d6902dad026cf76197d36443b9ffc` |
| 3 | 撤销 B | 45 | `6e183e125a4a569ecde9163ed2690da26f9177b0995e383be97a81b4a4c170b9` |

先用原公钥验证两份原签名，再用外部 OpenSSL 3.5.9 默认提供程序签署相同正文。
平台为 `darwin64-arm64-cc`，`OPENSSL_CONF=/dev/null`。隔离目录权限 0700，
`umask 077`，禁用核心转储。`genpkey -provider default -algorithm ML-DSA-65`
新生成一把一次性合成测试密钥，经匿名管道分给一次公钥导出和两次签名，
私钥没有写入文件或日志。每次签名把原始正文交给
`pkeyutl -provider default -sign -rawin -inkey /dev/stdin`，
另传 `-pkeyopt context-string:QGX/DIR/v1`。使用
[纯 ML-DSA-65](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)
默认随机化签名。表中的摘要只用来检查文件内容。以新密钥重做实验会得到不同字节。

## 新文件的三行

独立临时 Rust 程序检查 `pkey -pubout -outform DER` 导出的 1974 字节公钥，
核对下方命令里的完整 22 字节前缀，取剩下的 1952 字节。确认两把公钥不同，
两条指令各自的新旧签名不同，交叉验签结果符合下表后才写入新文件。
导入程序未调用被测库，源码 SHA-256 为
`91d6fe5a06f76c8e35dc9f5c6d046d02153ace447dd0705ec79b3da0e766d330`。

| 行号 | 内容 | 解码字节数 | 解码后 SHA-256 |
| ---: | --- | ---: | --- |
| 1 | 第二把裸验签公钥 | 1952 | `fafa65b60c65e75c4aa748f96814d36008b23d08b736298a7765912501b6e435` |
| 2 | A → B 的第二份签名 | 3309 | `219f9708e14bbff0782dec4f79a7aef935cda9dbaa62ad0280670f299aa6e6a5` |
| 3 | 撤销 B 的第二份签名 | 3309 | `986869c01ac049e5600c06da1e899e9f8bcb49a6d35b1be03fde5c7c408f7126` |

每行仅一个小写十六进制字段，行末 LF，无表头。共 17143 字节，全文 SHA-256 为
`80c10085e9ac5b6d2679596ede4cf964e7ee9bb27b509a97fd1ad25526070bd8`。
第 2、3 行均复用原文件对应行的正文，不重复存储正文。

## 仅用两个公开文件交叉验签

对每条指令各做下列四次验证，两条指令共计四次通过、四次拒绝。

| 签名来源 | 第一把公钥 | 第二把公钥 |
| --- | --- | --- |
| 原文件第 2 列 | 通过 | 拒绝 |
| 新文件唯一一列 | 拒绝 | 通过 |

在仓库根目录运行以下 Bash 命令。将 `OPENSSL` 指向 OpenSSL 3.5.9 的可执行文件，
或让 `PATH` 优先找到它。核对 [pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
的退出码和标准输出，以免把文件读取失败等执行错误算作签名无效。

```bash
set -eo pipefail
umask 077
export OPENSSL_CONF=/dev/null
first=tests/vectors/mlkem-updates.txt
second=tests/vectors/mlkem-admin.txt
d=$(mktemp -d)
trap 'rm -f "$d/first.der" "$d/second.der" "$d/body" "$d/first.sig" "$d/second.sig" && rmdir "$d"' EXIT
for key in first second
do
  {
    printf '%s' 308207b2300b0609608648016503040312038207a100
    head -n 1 "${!key}"
  } | xxd -r -p > "$d/$key.der"
done
for n in 2 3
do
  awk -v n="$n" 'NR == n {print $1}' "$first" | xxd -r -p > "$d/body"
  awk -v n="$n" 'NR == n {print $2}' "$first" | xxd -r -p > "$d/first.sig"
  awk -v n="$n" 'NR == n {print $1}' "$second" | xxd -r -p > "$d/second.sig"
  for sig in first second
  do
    for key in first second
    do
      code=0
      result=$("${OPENSSL:-openssl}" pkeyutl -provider default -verify -rawin \
        -pubin -inkey "$d/$key.der" -keyform DER -pkeyopt context-string:QGX/DIR/v1 \
        -in "$d/body" -sigfile "$d/$sig.sig") || code=$?
      if test "$sig" = "$key"
      then
        test "$code" -eq 0
        test "$result" = 'Signature Verified Successfully'
      else
        test "$code" -eq 1
        test "$result" = 'Signature Verification Failure'
      fi
      printf 'line %s, signature %s, key %s, %s\n' "$n" "$sig" "$key" "$result"
    done
  done
done
```

交叉验签失败时提供程序还可能在标准错误输出诊断信息。两份指令各自独立验签，
实际执行时仍要按照 [U56.3](../../specs/056-signed-updates.md) 检查当前登记和版本。
