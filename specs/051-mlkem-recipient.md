# Chapter 051　离线收件人登记与 60 次公开预检

[集成测试](../tests/internal/mlkem_recipient.rs)按 [048](048-mlkem-preflight.md)
组合 [046](046-mlkem-sizes.md)、[047](047-mlkem-spki.md)、[049](049-mlkem-public-checks.md)
和 [043](043-request-plan.md)。全部内容均为非敏感公开样本、公开摘要与请求计数。
不要求联网、OpenSSL 或任何真实收件人资料。

## R51.1　登记记录

每组只将第一把通过 NIST 编码检查的公钥登记为本地样本收件人。其他合法公钥仍然是
合法的编码。下表的选择是测试配置，不是 NIST 对身份的判定。以
[公开输入](../tests/vectors/mlkem-check.md)中对应编号的第五列解码为二进制，
在测试外用 OpenSSL 3.5.9 独立计算 SHA3-256。运行时不从待处理的来信生成预期值。

| 参数集 | 唯一登记 tcId | SHA3-256(ek) |
| --- | ---: | --- |
| 512 | 116 | `d33e1f5042eba9c50ac3a28a18e54eeb8bd34dacf5e2c67b2078c21be16feb6d` |
| 768 | 139 | `84258a6d10d34c966e834aea7b10d2e89714365d98be2755d5f674fce781559c` |
| 1024 | 158 | `60e0b004a747511389b720c164c205b7d4081ef17d5f1f9c3e7b594ea5f763a8` |

复核一项时在仓库根目录执行以下命令，确保工具版本与输入摘要匹配。请先确认管道
前两步都成功。命令不写入冻结文件。

```sh
awk '$3 == 139 { print $5 }' tests/vectors/mlkem-check.txt | xxd -r -p | openssl dgst -sha3-256
```

## R51.2　按层统计

按原分组顺序，让所有 30 个样本分别以裸格式和附加[独立记录的规范前缀](../tests/vectors/mlkem-exchange.md)
的 SPKI 形式通过预检。即使公钥本身不合格，也必须先按固定常量组装外层，避免用被测编码器
提前筛掉反例。最大输入 1590 字节。每种格式独立得到以下判定。

- 15 份模数检查拒绝，返回 PublicKey。
- 12 份格式合格但收件人摘要不同，返回 Recipient。
- 3 份得到已准备的公钥和请求计划，每份仅回报一次 m 的 32 字节计数。

逐个编号核对错误类别与实际请求数，成功项再对照登记摘要。合计 60 次预检只允许 6 次计数回报。
运行 `cargo test --frozen --lib poly::mlkem::preflight::recipient` 及其优化版本。
这些结果不证明收件人的私钥持有、密钥配对、信任记录新鲜性或加解密成功。
独立评审须另行核对 021、022 的真实密钥、随机源、工作区与清理、错误输出及
侧信道设计，参见[评审记录](../docs/secret-review.md)。
