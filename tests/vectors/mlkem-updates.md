# 同一管理公钥下的两条换钥指令和一条撤销指令

[公开样本](mlkem-updates.txt)用于核对 [U56.1–U56.4](../../specs/056-signed-updates.md)
和[离线同步](../../specs/057-offline-sync.md)。管理员从同一个登记 A 签出两条指令，
分别把收件人换到 B 和 C。两份签名都能通过验证。设备一旦采用 B，再收到 A → C
就要拒绝，因为当前登记已改变。另一台采用 C 的设备虽然也处于版本 8，却不能执行
针对 B 的撤销。两个例子都应在核对前态摘要时返回 `Parent`。

## 从三把收件人公钥构造登记

从 [NIST 公开公钥检查样本](mlkem-check.md) 的第 10 组取三条结果为 true 的
ML-KEM-768 记录。把 [mlkem-check.txt](mlkem-check.txt) 第五列解码为 1184 字节
裸公钥，用 OpenSSL 的 `dgst -sha3-256 -binary` 计算公钥摘要。管理指令和签名
由本次实验制作，NIST 只提供这三把收件人公钥。

| 登记 | tcId | 版本 | 有效期 | 复核截止点 | 退役历史 |
| --- | ---: | ---: | --- | ---: | --- |
| A | 139 | 7 | [100, 200) | 120 | 空 |
| B | 142 | 8 | [121, 240) | 180 | A 的公钥摘要 |
| C | 143 | 8 | [121, 240) | 180 | A 的公钥摘要 |

独立的临时 Rust 程序按 [R55.1](../../specs/055-mlkem-snapshot.md) 拼接登记。
每份内层以 ASCII `QGD1`、十六进制 `02 0c 0b 00` 和一字节历史条数开始。
接上版本、起点、终点、复核截止点四个大端 u64，随后写入 32 字节公钥摘要、
ASCII `recipient-01`、ASCII `QGX/FILE/v1` 和退役历史。再次用 OpenSSL
对整个内层取 SHA3-256，排除快照外层的设备时间。全程未调用被测库。

| 登记 | 字节数 | 前态摘要 |
| --- | ---: | --- |
| A | 96 | `01900e809e4e8c324e54e63a503e8171405ccd1cbb7fe05e8dfbbf9f598c2960` |
| B | 128 | `e4b001f3a0bebdc08c1ba7115e8020ea0e58434b5453fedab7da8debba4f1b48` |
| C | 128 | `7d9c9a8f589189700e3d2ecc403c2d1bb00001b3750f45310cc7a31ebb60f69f` |

## 签名与导入

指令按 U56.2 编码。ASCII `QGU1` 后接操作字节、前态摘要和大端 u64 预期版本。
撤销用 `02`，正文到此为止。换钥用 `01`，再追加新记录的四个大端 u64 和新公钥摘要。
下表中的 SHA-256 仅用于复核解码后的二进制输入。

| 行 | 内容 | 字节数 | SHA-256 |
| ---: | --- | ---: | --- |
| 1 | 管理员裸验签公钥 | 1952 | `72a7e58b07978637fc0e96ab60977088d3a4ed5e5ec5ffac21a0951b24e37abf` |
| 2 | A → B 正文 | 109 | `477c3954eb8adb2627267fb44e139c34b35d6902dad026cf76197d36443b9ffc` |
| 3 | 撤销 B 正文 | 45 | `6e183e125a4a569ecde9163ed2690da26f9177b0995e383be97a81b4a4c170b9` |
| 4 | A → C 正文 | 109 | `4fead7089fd3b34b4ccb716bd6a95aed50d9dc468b8ae74915f29c31a1540791` |

使用 OpenSSL 3.5.9 默认提供程序，平台为 `darwin64-arm64-cc`。
外部 `genpkey -algorithm ML-DSA-65` 生成一把临时合成测试密钥，通过匿名管道
分给一次公钥导出和三次签名。目录权限 0700，`umask 077`，禁用核心转储，
私钥未写入文件或日志。三次均使用
[纯 ML-DSA-65](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)
默认随机化签名，通过 `pkeyutl -sign -rawin` 传入原始正文，另用
`-pkeyopt context-string:QGX/DIR/v1` 指定十字节 ASCII 上下文。
只保留公开结果。用新密钥重做实验会得到不同字节。

导入程序逐字节核对 1974 字节 DER 公钥的 22 字节前缀，取余下部分作为第一行。
第 2 至 4 行各含正文和 3309 字节签名，用一个 ASCII 空格分隔。
各字段均为小写十六进制，无表头，每行以 LF 结束。全文共 24291 字节，SHA-256 为
`6679002b9459e3c0916df978bdf81aee3feb5c08d6aab6f2d6e2a93687ab82a4`。
正文构造与导入程序的源码 SHA-256 依次为
`613ba3be31fa5666830c73284db56c62b544f54d1a4a321e0e41e020710a2a2e`
和 `c1769f87d6e9fdfa14664803e4e1e4bca7d518f62cb01fa9e3b30d3cea3abda0`。

## 仅用公开文件复核

在仓库根目录执行下列 Bash 命令。将 `OPENSSL` 指向 OpenSSL 3.5.9 可执行文件，
或让 `PATH` 优先找到它。用 [pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
重验三份签名即可，无需生成新密钥。

```bash
set -eo pipefail
umask 077
file=tests/vectors/mlkem-updates.txt
d=$(mktemp -d)
trap 'rm -f "$d/pk.der" "$d/body" "$d/sig" && rmdir "$d"' EXIT
{
  printf '%s' 308207b2300b0609608648016503040312038207a100
  head -n 1 "$file"
} | xxd -r -p > "$d/pk.der"
for n in 2 3 4
do
  awk -v n="$n" 'NR == n {print $1}' "$file" | xxd -r -p > "$d/body"
  awk -v n="$n" 'NR == n {print $2}' "$file" | xxd -r -p > "$d/sig"
  "${OPENSSL:-openssl}" pkeyutl -provider default -verify -rawin -pubin \
    -inkey "$d/pk.der" -keyform DER -pkeyopt context-string:QGX/DIR/v1 \
    -in "$d/body" -sigfile "$d/sig"
done
```

导入前、从冻结文件重新解码后，三份原件均输出 `Signature Verified Successfully`，
退出码 0。单独把上下文换为 `QGX/DIR/v2`，三份均输出 `Signature Verification Failure`，
退出码 1。其他执行错误不能算作验签拒绝。实验仅覆盖公开验签和指令绑定，
实际设备仍需独立配置有权管理该槽的公钥，并保护本机提交记录。
