# Chapter 089　把签名者身份、管理修订号和公钥历史放在同一份登记里

## V89.1　信任来源与首次登记

[内部实现](../src/verification/registry.rs)只接受非敏感的公开输入和中间量。
沿用 [K40–41](040-verification-keys.md)、[P69](069-verification-spki.md) 与
[P71](071-pinned-verifier.md) 的算法、编码、标准版本及勘误，不改变原有入口。
遵循 [ADR 0002](../docs/adr/0002-internal-modules.md)、
[0004](../docs/adr/0004-secret-handling.md) 与 [0006](../docs/adr/0006-offline-and-transport.md)。
所有接口仅在库内可见，不接触私钥、随机源、系统时钟、文件或网络。

`Verifier::new(Registration { identity, purpose, scheme, revision, pin, der })`
只供首次登记。按顺序检查以下条件。

1. 本地身份是 1 至 255 字节的二进制标识，不规范化，不截断，非法返回 `Identity`。
   应用在自己的命名空间内选定唯一身份和用途，不能信任消息自报的标识。
2. 管理修订号是非零 u64，非法返回 `Revision`。与公钥代次独立编号。
3. 完整公钥 DER 可以由不可信方提供。其余配置来自独立可信渠道。
   以 P71 的 `from_spki` 核对指定算法、完整 DER 摘要，再检查上下文、代次和时间窗。
   不允许先按公钥长度猜测参数或从 DER 重算期望摘要充当可信配置。

成功时状态为允许，最高观测时间为 0，八个退役位置均空。登记只借用身份、用途和
DER 中的原始公钥，保留一份 32 字节完整 DER 摘要。存储不随请求数增长，
在受测的 32 与 64 位平台上登记对象至多 512 字节，不含被借用的数据和算法调用栈。
`status()` 依次返回管理修订号、公钥代次、状态和最高观测时间。不向调用方借出内部槽、
可写公钥配置或退役记录。登记对象不能复制或克隆。

## V89.2　有序更新

管理指令的来源、授权与串行化由应用保证。每次写操作必须包含预计的当前修订号、
拟采用的新修订号和预期公钥代次，三者都是 u64。先记录受信时刻，回退立即返回
`ClockRollback`。若预计修订号不等于当前值，或新值小于等于当前值，返回 `Revision`。
允许跳号，不对修订号作加法，不允许回绕。检查失败仍保留已观测的新时间。

- `change(now, expected_revision, next_revision, generation, action)` 接着按 K41
  检查代次和操作。暂停、恢复和撤销沿用原状态表。再次撤销可以成功，仍须使用新修订号。
- `rotate(now, expected_revision, next_revision, generation, Replacement { pin, der })` 按 P71.2
  核对完整公钥和换入条件。只调用登记持有的历史记录版本。退役摘要使用原始公钥，
  不得误用 DER 摘要。成功时把前一把公钥加入历史，换入新摘要、公钥与有效期，恢复允许。
  旧公钥不能通过提高代次重新进入。记录已满则拒绝新轮换，不能淘汰旧项腾位置。

只在管理操作成功后推进修订号。失败时除最高观测时间外，上一份登记必须保持不变。
修订号达到 u64 最大值时，无法再提交新的管理操作。宿主必须在耗尽之前完成受控迁移，
无法确认当前授权、时间或最新可信记录时停止受理。不得重置修订号或以首次登记代替恢复。

## V89.3　验签与验收

`verify(now, expected_purpose, message, signature)` 只在调用方选定的登记上按 K40.2
执行一次原有验签，返回独占借用该登记和原文的 `Verified`。应用负责消息预算、身份路由、
原文的业务语义与防重放。身份和管理修订号属于本地策略，未添加到已签原文中。
如果两个主体共用同一公钥和用途，仅凭签名不能区分二者。宿主必须限制这种配置，
或要求应用在被签名的正文中明确主体并核对。不要把验签成功当作入账授权。

[回归测试](../tests/internal/verifier_registry.rs)使用 P71.3 的独立公钥摘要和
[公开合成交易签名](../tests/vectors/transfer-signatures.md)。按状态表检查错误顺序、
边界和拒绝原子性。对不同修订序列使用独立的有限状态模型。宿主编译探针验证外部无法取出
登记的槽、复制登记、持有结果时换钥或写入原文。测试、规格与必需清单须与实现分开评审。

## V89.4　历史容量的独立答案

用十个不同的合成 32 字节串测试换钥容量。每个字节分别取同一值 0 到 9，
不对应实际签名者，不用于验签。把每个字节串按 P69 的 SHAKE-128s 公钥编码，
以 OpenSSL 3.5.9 的 ASN.1 生成器、独立公钥读写和 SHA3-256 生成十条静态期望，
保存在测试的 `PINS`。从首把公钥开始连续采纳八次换入，再检查历史已满时
同钥、退役公钥和全新公钥三种不同拒绝。仍须允许撤销。

```sh
set -eo pipefail
openssl version
for i in 0 1 2 3 4 5 6 7 8 9; do
  raw=$(printf "%02x" "$i" | awk '{for(j=0;j<32;j++) printf "%s",$1}')
  printf 'asn1=SEQUENCE:spki\n[spki]\nalgorithm=SEQUENCE:identifier\nkey=FORMAT:HEX,BITSTRING:%s\n[identifier]\noid=OID:2.16.840.1.101.3.4.3.26\n' "$raw" |
    openssl asn1parse -genconf - -noout -out - |
    openssl pkey -pubin -inform DER -pubout -outform DER | openssl dgst -sha3-256
done
```

在项目根目录执行 `cargo test --frozen --lib verification::registry::tests`。
复核以上十行时按原顺序逐条核对，不使用待测实现产生期望摘要。
