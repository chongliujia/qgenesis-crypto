# Chapter 054　从旧公钥到新公钥的 36 次预检

[集成测试](../tests/internal/mlkem_delivery.rs)按 [052–053](052-mlkem-directory.md)
检查离线收件人换钥。[公开样本](../tests/vectors/mlkem-check.md)沿用
[049](049-mlkem-public-checks.md) 的来源、摘要和用例编号。每档选择两把编码合格的
公钥，分别为 116 → 118、139 → 142、158 → 160。以登记时单独计算的裸公钥摘要
为准，不能使用被测实现生成期望值。裸公钥和加上 [047](047-mlkem-spki.md)
所列固定前缀的 DER 输入各重复一次。参数集、路由与时间由测试固定。

完整的六个期望摘要写在测试的 Pair 表中，用 OpenSSL 3.5.9 从冻结样本的第五列独立复算。
先核对 [049 的来源与摘要](../tests/vectors/mlkem-check.md)，再在仓库根目录选取单个用例。
例如 142 号应提取到一行 2368 个十六进制字符，二进制摘要以 `5ed9704309165d46` 开头。

```sh
awk '$3 == 142 {print length($5)}' tests/vectors/mlkem-check.txt
awk '$3 == 142 {print $5}' tests/vectors/mlkem-check.txt | xxd -r -p | openssl dgst -sha3-256
```

## R54.1　一次交付顺序

版本 7 的密钥窗口为 [100, 200)，复核截止 120。时刻 121 安装版本 8，
窗口为 [121, 240)，复核截止 180。时刻 122 撤销版本 8。每条路径执行以下六次预检。

| 时间 | 来信 | 预期 |
| --- | --- | --- |
| 119 | 旧钥 | 通过 |
| 119 | 新钥 | Input(Recipient) |
| 120 | 旧钥 | Stale |
| 121 | 旧钥 | Input(Recipient) |
| 121 | 新钥 | 通过 |
| 122 | 新钥 | Revoked |

合计 36 次。12 次成功各核对公钥摘要以及一次 m 的 32 字节计数。失败不发起请求。
不生成随机数或密文，不证明私钥持有、身份核验、通讯录分发或交付成功。

## R54.2　编译期边界

[宿主探针](../xtask/src/verification.rs)按 [K41.3](040-verification-keys.md) 使用锁定的
rustc。正例在读完结果后修改原输入、撤销对应登记。反例在公钥或请求计划引用的
最后使用之前尝试撤销，要求 E0499。提前写入原公钥要求 E0506。复制和克隆槽分别要求
E0277。其他诊断、异常退出或意外成功均不算通过。不编译外部提供的源代码。

运行 `cargo test --frozen --lib poly::mlkem::recipient::delivery` 与对应优化版本，
以及 `cargo test --manifest-path xtask/Cargo.toml --frozen verification::`。
