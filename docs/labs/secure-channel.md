# 加密通信与交易重试的本机实验

第 036 章先核对跨记录的应用消息，第 039 章再让同一笔 114 字节的合成交易经两条连接送达。
整个实验只使用本机回环接口、一次性测试凭据和零价值的固定样本。Rust 宿主工具负责帧与状态。
TLS、签名和 CMS 都由 OpenSSL 进程完成。核心库不接触凭据。

```text
钱包    交易 114 B + ML-DSA-65 签名 3309 B → CMS 收件信封
传输    TLS 1.3（X25519MLKEM768，AES-256-GCM，Ed25519 测试证书）
网关    结束 TLS，交给队列的内容仍是信封
结算    认证解密 → 校验长度 → 用预先认可的公钥验签 → 判断账户序号
```

网关证书、钱包签名公钥、结算收件证书承担三种职责。网关拿不到收件私钥时，
仍可见信封长度、收件标识和时序。实验在同一用户下模拟角色，没有进程间的正式密钥访问控制。
CMS 用 RSA-3072 OAEP 保护内容密钥，只能演示传统公钥保密。交易签名采用后量子算法。
TLS 身份由传统 Ed25519 证书验证。算法名称不能替代对各层保护范围的判断。

## 先核对 Rust 工具

在仓库根目录使用固定 Rust 工具链，预先准备独立的 xtask 依赖和锁文件。

```bash
cargo xtask wire ipv4 1500 0 3309
cargo xtask frames send | cargo xtask frames check
cargo xtask transfer emit | openssl dgst -sha3-256
```

第一条在理想分段下得到 3331 字节和至少 3 段。第二条的 40472 字节含 8 个四字节长度头。
第三条的摘要应为 `591c1f86badd0719486cfbd0a97798f8d3e3789b48db32d7175bfa1d23685b5c`。
对照[长度模型](../../specs/031-tcp-budget.md)、[合成帧](../../specs/036-tls-frames.md)
和[固定交易](../../specs/039-transaction.md)。

## 让字节经过三条独立的加密连接

使用 Bash、GNU timeout、OpenSSL 3.5.9，以及支持双向打开 FIFO 的本机环境。
先用 `openssl version` 和 `openssl list -tls-groups -tls1_3` 确认路径和算法组。
保持 127.0.0.1 上的 39467–39469 端口空闲。外部工具只处理脚本在私有临时目录生成的材料。
不要替换成实际账户、敏感文件或真实证书。第一个端口会先做一次错误主机名的反例。
打开 FIFO 使服务端标准输入在接收期间保持有效，实际数据来自 TLS 连接。每个客户端限时 10 秒，
每个服务端限时 25 秒。服务器就绪等待只适用于本机实验。

```bash
bash <<'QGENESIS'
set -euo pipefail
umask 077
unset SSLKEYLOGFILE
export CARGO_NET_OFFLINE=true
work=$(mktemp -d)
server=""
cleanup() {
  if [ -n "$server" ]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  rm -f "$work"/*.pem "$work"/*.bin "$work"/*.der "$work"/*.log "$work/fifo"
  rmdir "$work"
}
trap cleanup EXIT

cargo xtask frames send > "$work/frames.bin"
cargo xtask transfer emit > "$work/tx.bin"
openssl req -x509 -quiet -newkey ed25519 -noenc -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost' -keyout "$work/tls.pem" -out "$work/site.pem"
mkfifo "$work/fifo"
exec 3<>"$work/fifo"
client() {
  timeout 10s openssl s_client -connect "$endpoint" -tls1_3 -brief -no_ign_eof -nocommands \
    -servername localhost -verify_hostname "$1" -verify_return_error \
    -CAfile "$work/site.pem" -no-CApath -no-CAstore \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384
}
transmit() {
  local endpoint="127.0.0.1:$1" count=1 rc=0
  if [ "$1" = 39467 ]; then count=2; fi
  timeout 25s openssl s_server -accept "$endpoint" -naccept "$count" -quiet -ign_eof \
    -cert "$work/site.pem" -key "$work/tls.pem" -tls1_3 -num_tickets 0 \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 <&3 > "$3" &
  server=$!
  sleep 1
  kill -0 "$server"
  if [ "$count" = 2 ]; then
    client wrong.invalid < /dev/null 2>"$work/error.log" || rc=$?
    test "$rc" -eq 1
    grep -F "num=62:hostname mismatch" "$work/error.log"
  fi
  client localhost < "$2" 2>"$work/error.log"
  grep -F 'Verification: OK' "$work/error.log"
  grep -F 'Negotiated TLS1.3 group: X25519MLKEM768' "$work/error.log"
  wait "$server"
  server=""
  cmp "$2" "$3"
}
transmit 39467 "$work/frames.bin" "$work/received.bin"
cargo xtask frames check < "$work/received.bin"

# 钱包签署完整交易。节点预先认可 wallet-pub.pem，公钥不随交易传入。
openssl genpkey -algorithm ML-DSA-65 -out "$work/wallet.pem"
openssl pkey -in "$work/wallet.pem" -pubout -out "$work/wallet-pub.pem"
openssl pkeyutl -sign -rawin -inkey "$work/wallet.pem" -in "$work/tx.bin" \
  -pkeyopt context-string:QGX/TX/v1 -out "$work/sig.bin"
cat "$work/tx.bin" "$work/sig.bin" > "$work/signed.bin"
test "$(wc -c < "$work/signed.bin")" -eq 3423

# 结算方的收件证书与网关的 TLS 证书分离。
openssl req -new -x509 -newkey rsa:3072 -noenc -quiet -days 1 -subj /CN=settlement \
  -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=critical,keyEncipherment' \
  -keyout "$work/pay.pem" -out "$work/pay-pub.pem"
for id in 1 2; do
  openssl cms -encrypt -binary -aes-256-gcm -outform DER \
    -in "$work/signed.bin" -out "$work/$id.der" -recip "$work/pay-pub.pem" \
    -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -keyopt rsa_mgf1_md:sha256
  transmit "$((39467 + id))" "$work/$id.der" "$work/queue$id.der"
  # 只有成功完成认证解密，才读取受保护的临时文件。
  openssl cms -decrypt -binary -inform DER -in "$work/queue$id.der" \
    -recip "$work/pay-pub.pem" -inkey "$work/pay.pem" -out "$work/plain.bin"
  test "$(wc -c < "$work/plain.bin")" -eq 3423
  head -c 114 "$work/plain.bin" > "$work/body$id.bin"
  tail -c 3309 "$work/plain.bin" > "$work/proof.bin"
  openssl pkeyutl -verify -rawin -pubin -inkey "$work/wallet-pub.pem" \
    -pkeyopt context-string:QGX/TX/v1 -in "$work/body$id.bin" -sigfile "$work/proof.bin"
done
rc=0
cmp -s "$work/1.der" "$work/2.der" || rc=$?
test "$rc" -eq 1
wc -c "$work/1.der" "$work/2.der"
cmp "$work/body1.bin" "$work/body2.bin"
cat "$work/body1.bin" "$work/body2.bin" | cargo xtask transfer replay
QGENESIS
```

## 如何判定结果

1. 先出现主机名不匹配，错误号 62。服务端可能同时显示预期的证书告警。随后三次正确连接
   都必须有 `Verification: OK` 和指定混合组。任何一端异常退出都应停止。
2. 第一条成功连接逐字节比对原始流，Rust 再报告 `frames=8 bytes=40472 ok`。
   连接结束作为本次实验的输入终点。连续服务要使用有上限的应用层帧和超时。
3. 另两条连接分别发送随机化加密后的信封。签署的是原始 114 字节，独立上下文为
   `QGX/TX/v1`。两个信封应不同，两个正文应相同，两个签名都应验证成功。
   明文只在认证解密成功后读取，未通过验签的正文不进入状态实验。
4. 初始状态为 `[2000, 300, 7]`。首次提交后为 `[750, 1550, 8]`，重复送达仍为同一状态。
   以信封摘要去重会把重试认作新请求。正式系统要用授权身份、业务域、账户序号及规范正文
   区分重试和冲突，原子地持久化余额、序号及结果。此处的内存示例无法保证跨进程、崩溃恢复或多节点行为。
   不使用早期数据发起扣款，不把 TLS 成功当作交易授权。

本实验用先签后加密隐藏交易内容和签名。[离线文件例子](offline-files.md)签署的是整个信封，
外部可先验签，两者的签名对象和用途标识不同。每次运行会重新生成测试材料。正常退出清理
临时文件，异常终止和底层存储介质不保证擦除。实验依据见
[OpenSSL s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/)、
[s_server](https://docs.openssl.org/3.5/man1/openssl-s_server/)、
[CMS](https://docs.openssl.org/3.5/man1/openssl-cms/)、
[TLS 1.3](https://www.rfc-editor.org/rfc/rfc9846.html) 和
[数据库事务](https://www.postgresql.org/docs/current/tutorial-transactions.html)。
