# Chapter 048　按收件人记录核对封装前的公开输入

[库内入口](../src/poly/mlkem/preflight.rs)只验证公开元数据、公钥、公开密文和测试中的
请求计数。沿用 [019](019-mlkem-public-key.md)、[021](021-mlkem-encapsulation.md)、
[022](022-mlkem-decapsulation.md) 和 [043](043-request-plan.md)。
[ADR 0004](../docs/adr/0004-secret-handling.md) 规定的秘密路径另行评审。
不接收或生成私钥、随机字节、共享秘密，也不判断双方是否得到相同密钥。

## P48.1　公开预检

调用方明确选定 MlKem 参数集。每个长度输入均为 usize，要求与
[046](046-mlkem-sizes.md) 完全匹配。先比较输出所需的字节数，禁止对不可信长度
做加法、分配或截断。失败为 OutputLength。三条路径的成功结果都含有对应的公开请求
计划，无隐式执行、输出写入和随机源调用。调用方仍负责真实缓冲区可用性及实际平台预算。

| 方法 | 检查顺序 | 成功后可核对的请求 |
| --- | --- | --- |
| preflight_generation | 裸公钥与展开解封装密钥的目标长度 | d、z 各 32 字节 |
| preflight_encapsulation | 密文及共享秘密目标长度、指定格式的公钥、收件人的预存摘要 | m 一次 32 字节，另返回借用公钥的 PreparedKey |
| preflight_decapsulation | 共享秘密目标长度、收到的公开密文字节数 | 无，另返回分段视图 Ciphertext |

KeyInput::Raw 和 KeyInput::Spki 分别调用裸公钥准备或 [047 DER 入口](047-mlkem-spki.md)。
公钥编码失败为 PublicKey，禁止切换格式或参数集。预先登记的公开 SHA3-256(ek)
为完整 32 字节，逐字节精确核对，不符为 Recipient。比较公开数据不提供恒定时间保证。
密文长度错误为 CiphertextLength，任何恰好匹配的密文只得到布局视图。后续操作中
仍须单独验证秘密密钥，不得开放内部选择结果。

## P48.2　信任与资源

摘要匹配是本项目离线收件人策略。FIPS 203 的公钥格式检查本身不要求一份登记簿。
收件人身份、算法、参数集、裸公钥摘要、有效期、用途与撤销状态必须通过独立可信的
方式登记并保持新鲜。不可从同一份不可信来信同时取公钥和预期摘要。摘要不含 DER
前缀，不能作为证书指纹混用。多次核对同一公钥也不能代替认证和密钥确认。

输入均借用，公开摘要 32 字节，沿用原有公钥解析和 SHA3-256 的资源上限。无缓存、
堆分配和 I/O。运行 `cargo test --frozen --lib poly::mlkem::preflight::tests` 和优化版。
[测试](../tests/internal/mlkem_preflight.rs)用三组[独立公开样本](../tests/vectors/mlkem-exchange.md)
和合成输入核对数量、每个摘要位置、用途错配、错误优先级、声明强度不足、请求失败和
精确长度。格式或身份失败时不能发出请求。预检成功只代表该层检查通过。
