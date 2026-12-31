# Chapter 103　先收到原文、最后收到签名时，如何限定验签的工作区

## T103.1　范围和长度

[核心接收状态](../src/verification/registry/attached.rs)仅处理非敏感的公开字节，
包括配置、输入、中间状态和结果。沿用 [V89](089-verifier-registry.md)、
[D91](091-verifier-document.md) 和 [V93](093-verifier-receipt.md) 的标准、勘误、
纯 ML-DSA 三组和纯 SLH-DSA 十二组参数、公钥登记、用途、时刻和签名错误。
遵守 [ADR 0001](../docs/adr/0001-workspace.md)、
[0002](../docs/adr/0002-internal-modules.md)、[0003](../docs/adr/0003-rust-verification.md)、
[0004](../docs/adr/0004-secret-handling.md) 及 [0006](../docs/adr/0006-offline-and-transport.md)。
无公开 API、秘密数据、堆分配或 I/O。

一次操作只接收 `原文 || 原始签名`。宿主独立指定登记、用途和原文字节数 M。
帧头由宿主验证，不能用于选择算法或决定分配空间。签名覆盖的原文与独立的上下文
保持不变，不把帧头、时间、身份、摘要或回执加入签名输入。
`Verifier::attached_len(M)` 不观察时间。M 超过 1,048,576（V93）返回 `Limit`。
否则返回 M 加上当前参数集的签名字节数 S。S 与 V97 使用相同的长度计算，
范围 2,420 至 49,856。总长最多 1,098,432 字节，适合 32 位和 64 位目标。
空原文仍要收全签名。无需提前接收或缓存其他记录。

## T103.2　借用与失败

1. `begin_attached(now, purpose, M, workspace)` 按 K40 先观察时间、检查状态、有效期及用途，
   再查 M 和调用方提供的空间。空间不足返回 `Workspace`。失败不写入工作区。
   只使用前 M + S 个字节，独占借用至最后一次使用。启动时记下登记信息，不锁住登记。
   宿主仍可暂停、撤销或换钥，须独立保存最新状态及已推进的时钟。
2. `remaining()` 返回尚缺的字节数。`update(part)` 接受任意分块，允许空片，
   一次可以跨过原文与签名的分界。片段超过剩余量时返回 `Length`，该片段完全不写，
   进入终止状态。此后查询余量、继续输入和完成均返回 `Aborted`，完成时的时钟错误优先。
   丢弃或失败时，已写前缀留在调用方空间中，不能据此交付。没有擦除保证。
3. `finish(self, verifier, now)` 消费一次接收。首先观察当前可信时间，
   低于当前登记的最高时刻或接收起点均返回 `ClockRollback`。再查终止状态和长度，
   缺字节返回 `Length`。核对开始时的身份、修订号、代次、算法、有效区间、原始公钥和用途，
   分别返回 `Identity`、`Revision`、`Generation` 或 `Registration`。管理操作成功过，
   即使已恢复至相同状态，也必须重新接收。最终按当前登记重新授权并验签。
   登记和签名错误统一包在 `Verification` 中。
4. 只有成功才交出 V93 的 `Recorded`，独占借用当前登记，借用工作区。
   `message()` 和新增的 `signature()` 返回刚核对的原文字节和签名字节。
   `snapshot()` 和 `seal()` 对应最后一次检查的状态，QGV1、QGR1 格式保持不变。
   回执不表示业务已提交。宿主需核对顺序、唯一性和批次末尾，独立保护所需历史。

每份输入最多复制 M + S 个公开字节至指定工作区，完成时至多做一次 V93 的验签和回执计算。
接收状态只保存借用和固定大小的公开元数据，不内置最大长度缓冲。
在受测 32 位和 64 位目标上，接收状态的静态对象预算为 160 字节，含 V90 快照的
成功回执预算为 1,024 字节。二者均不含工作区、外部数据、验签栈或运行时。
宿主另限调用次数及耗时。
若接收开始前已有可信配置选定的分离签名，仍可使用 D91 的原文分块和回读流程。

## T103.3　验收

对照 [T73](073-signed-stream.md) 的长度表、[冻结样本与摘要](../tests/vectors/transfer-signatures.md)
和 V93.4 独立答案。检查 15 个参数集、跨界分块、空片、预算、尾部保护、终止、错误签名、
时钟和管理变化。编译探针单独检查借用、不可复用与交付权限。
本规格、断言、测试名、共享长度和回执生成改动应分别评审。

```sh
cargo test --frozen --lib verification::registry::attached::tests
cargo test --frozen --release --lib verification::registry::attached::tests
```

## T103.4　独立回执

[测试](../tests/internal/attached.rs)的 15 组常量按文件顺序取
`transfer-signatures.txt` 各行第 2、3 列的公钥与签名，
按 [P69](069-verification-spki.md) 的算法标识及 V90.2 独立拼接。
正文取 [H74 向量](../tests/vectors/transfer-history.md)第 2 行第 2 列，
身份为 `node-A`，用途为 `QGX/TX/v1`，修订号 7，代次 4，
有效期 [10,30)，时刻 14，允许验签，无退役公钥。
输入文件的 SHA-256 见[冻结校验表](../tests/vectors/SHA256SUMS)。
以下在 Bash 或 Zsh 中用 OpenSSL 3.5.9 和 4.1.0 复核。
每行是完整 DER 指纹和 QGR1 摘要，末行是
[D80 空文件样本](../tests/vectors/document-signatures.md)的 DER 指纹。

```sh
set -eo pipefail
openssl version
hex_digest() { xxd -r -p | openssl dgst -sha3-256 -binary | xxd -p -c 32; }
header=51475631060900000000000000070000000000000004000000000000000a000000000000001e
fields=6e6f64652d415147582f54582f763100000000000000000e00
body=$(awk 'NR==2 {print $2}' tests/vectors/transfer-history.txt | hex_digest)
for row in {1..15}; do
  oid=$((row+16))
  keyhex=$(awk -v r="$row" 'NR==r {print $2; exit}' tests/vectors/transfer-signatures.txt)
  pin=$(printf 'asn1=SEQUENCE:spki\n[spki]\nalgorithm=SEQUENCE:identifier\nkey=FORMAT:HEX,BITSTRING:%s\n[identifier]\noid=OID:2.16.840.1.101.3.4.3.%s\n' "$keyhex" "$oid" |
    openssl asn1parse -genconf - -noout -out - |
    openssl pkey -pubin -inform DER -pubout -outform DER |
    openssl dgst -sha3-256 -binary | xxd -p -c 32)
  qgv=$(printf '%s%s%s' "$header" "$pin" "$fields" | hex_digest)
  sig=$(awk -v r="$row" 'NR==r {print $3; exit}' tests/vectors/transfer-signatures.txt | hex_digest)
  qgr=$(printf '51475231%s%s%s' "$qgv" "$body" "$sig" | hex_digest)
  printf '%s %s\n' "$pin" "$qgr"
done
awk 'NR==5 {print $3}' tests/vectors/document-signatures.txt | hex_digest
```
