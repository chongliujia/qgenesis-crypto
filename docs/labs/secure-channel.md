# 加密通信与交易重试的本机实验

第 036 章先核对跨记录的应用消息，第 039 章再让同一笔 114 字节的合成交易经两条连接送达。
整个实验只使用本机回环接口、一次性测试凭据和零价值的固定样本。Rust 宿主工具负责帧与状态。
TLS、签名生成和 CMS 由独立 OpenSSL 进程完成。末节另由 Rust 逐帧验签。核心库不接触凭据。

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

## 让连续五帧签名交易经过本机 TLS

这里单独复现[第 074 章](../../specs/074-transfer-corpus.md)的公开流。
五帧使用预先签好的合成正文。仅 TLS 终端之间有传输加密，没有额外的 CMS 收件信封。
临时 Ed25519 证书只用来验证服务器身份。ML-DSA-65 校验在 TLS 接收之后另行执行。

预装上文所列工具，保持本机 39470 和 39471 端口可用。确认 PATH 中的
`openssl` 和 `OPENSSL_DIR/bin/openssl` 指向同一套兼容安装。
[客户端选项](https://docs.openssl.org/3.5/man1/openssl-s_client/) `-max_send_frag 1024`
把发送分片的上限设为 1,024 字节。它不设置 TCP 段长，也不代表测得的 MTU。
先验证错误主机名确实失败。第二条成功的 TLS 连接由发送方主动少写最后一个字节，
两端仍须正常退出。接收命令只能对第一份完整数据输出汇总。

```bash
bash <<'QGTRANSFERTLS'
set -euo pipefail
umask 077
unset SSLKEYLOGFILE
export CARGO_NET_OFFLINE=true
work=$(mktemp -d)
server=""
cleanup_transfer_lab() {
  if [ -n "$server" ]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  for file in "$work"/*; do
    if [ -e "$file" ]; then unlink "$file"; fi
  done
  rmdir "$work"
}
trap cleanup_transfer_lab EXIT
cargo xtask transfer send >"$work/good"
test "$(wc -c <"$work/good")" -eq 17135
head -c 17134 "$work/good" >"$work/short"
openssl req -new -x509 -quiet -newkey ed25519 -noenc -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost' -keyout "$work/key.pem" -out "$work/site.pem"
mkfifo "$work/control"
exec 3<>"$work/control"
transfer_client() {
  timeout 10s openssl s_client -brief -no_ign_eof -nocommands -max_send_frag 1024 \
    -connect "$address" -servername localhost -verify_hostname "$1" -verify_return_error \
    -CAfile "$work/site.pem" -no-CApath -no-CAstore -tls1_3 \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384
}
for delivery in good short; do
  address=127.0.0.1:39470
  count=2
  if [ "$delivery" = short ]; then address=127.0.0.1:39471; count=1; fi
  timeout 25s openssl s_server -quiet -ign_eof -accept "$address" -naccept "$count" \
    -cert "$work/site.pem" -key "$work/key.pem" -num_tickets 0 -tls1_3 \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 \
    <&3 >"$work/received" 2>"$work/server.log" &
  server=$!
  sleep 1
  kill -0 "$server" || { cat "$work/server.log"; exit 1; }
  if [ "$delivery" = good ]; then
    rc=0
    transfer_client wrong.invalid </dev/null 2>"$work/client.log" || rc=$?
    test "$rc" -eq 1
    grep -F 'num=62:hostname mismatch' "$work/client.log"
  fi
  transfer_client localhost <"$work/$delivery" 2>"$work/client.log"
  wait "$server"
  server=""
  grep -F 'Verification: OK' "$work/client.log"
  grep -F 'Negotiated TLS1.3 group: X25519MLKEM768' "$work/client.log"
  grep -F 'Ciphersuite: TLS_AES_256_GCM_SHA384' "$work/client.log"
  cmp "$work/$delivery" "$work/received"
  wc -c <"$work/received"
  if [ "$delivery" = good ]; then
    cargo xtask transfer receive <"$work/received"
  else
    rc=0
    cargo xtask transfer receive <"$work/received" >"$work/report" 2>"$work/error" || rc=$?
    test "$rc" -eq 1
    test ! -s "$work/report"
    grep -F 'UnexpectedEof' "$work/error"
  fi
done
QGTRANSFERTLS
```

两个客户端均须报告证书校验通过、混合组和指定密码套件，接收文件分别与各自发送文件一致。
17,135 字节输出三次入账、两次重复以及 `[0, 2300, 10]`。17,134 字节的最后一份签名缺一字节，
应用必须报告 `UnexpectedEof` 且成功输出为空。这里只收发公开材料，不记录 TLS 会话秘密。
测试在回环接口上进行，无法据此判断广域网的带宽、丢包或实际数据段数量。

## 把解密后的流直接交给逐帧读端

第 104 章另用本机端口 39472–39474。沿用上面的 OpenSSL 3.5.9、GNU timeout 和 Bash。
用一个 FIFO 把服务器标准输出直接接到 `cargo xtask offline stream` 的标准输入，
不把收到的整批交易另存为中间文件。发送端只提供冻结样本，最后一次将第 5 帧签名最后的
`1d` 改为 `1c`。完整批次、截短批次和等长改动分别建连。只有完整批次可产生成功汇总。
发送端须关闭连接，读端仍要检查整批结束。脚本要求可信静止工作树，运行期间不要修改源码。

```bash
bash <<'QGSTREAMTLS'
set -euo pipefail
umask 077
unset SSLKEYLOGFILE
export CARGO_NET_OFFLINE=true
work=$(mktemp -d)
server=""
receiver=""
cleanup_stream_lab() {
  for child in "$server" "$receiver"; do
    if [ -n "$child" ]; then
      kill "$child" 2>/dev/null || true
      wait "$child" 2>/dev/null || true
    fi
  done
  for file in "$work"/*; do
    if [ -e "$file" ]; then unlink "$file"; fi
  done
  rmdir "$work"
}
trap cleanup_stream_lab EXIT
openssl version
cargo xtask transfer send >"$work/good"
test "$(wc -c <"$work/good")" -eq 17135
head -c 17134 "$work/good" >"$work/length"
{ cat "$work/length"; printf '\034'; } >"$work/signature"
printf '%s\n' 'frames=5 applied=3 duplicates=2 state=[0, 2300, 10]' >"$work/expected"
openssl req -new -x509 -quiet -newkey ed25519 -noenc -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost' -keyout "$work/key.pem" -out "$work/site.pem"
mkfifo "$work/control" "$work/input"
exec 3<>"$work/control"
port=39472
for delivery in good length signature; do
  address=127.0.0.1:$port
  port=$((port+1))
  timeout 90s cargo xtask offline stream 3>&- <"$work/input" >"$work/result" 2>"$work/err" &
  receiver=$!
  timeout 75s openssl s_server -quiet -ign_eof -accept "$address" -naccept 1 \
    -cert "$work/site.pem" -key "$work/key.pem" -num_tickets 0 -tls1_3 \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 \
    <&3 >"$work/input" 2>"$work/server.log" &
  server=$!
  sleep 1
  kill -0 "$server" || { cat "$work/server.log"; exit 1; }
  timeout 60s openssl s_client -brief -no_ign_eof -nocommands -max_send_frag 1024 \
    -connect "$address" -servername localhost -verify_hostname localhost -verify_return_error \
    -CAfile "$work/site.pem" -no-CApath -no-CAstore -tls1_3 \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 \
    <"$work/$delivery" 2>"$work/client.log"
  wait "$server"
  server=""
  rc=0
  wait "$receiver" || rc=$?
  receiver=""
  printf '%s  ' "$delivery"
  wc -c <"$work/$delivery"
  grep -F 'Verification: OK' "$work/client.log"
  grep -F 'Negotiated TLS1.3 group: X25519MLKEM768' "$work/client.log"
  grep -F 'Ciphersuite: TLS_AES_256_GCM_SHA384' "$work/client.log"
  if [ "$delivery" = good ]; then
    test "$rc" -eq 0 || { cat "$work/err"; exit 1; }
    cmp "$work/result" "$work/expected"
    cat "$work/result"
  else
    test "$rc" -eq 1
    test ! -s "$work/result"
    grep -Fx "Error: \"stream replay: expected ok, got $delivery\"" "$work/err"
  fi
done
QGSTREAMTLS
```

这里检查的是本机进程、连接和应用层的不同结果。TLS 服务器没有要求客户端证书。
服务器端的样本验签使用独立预置的 ML-DSA-65 公钥。接收过程中只要某个进程失败、
诊断不匹配或超时，就不能按一次成功交付处理。运行时需另管临时文件、子进程和阻塞时间。
脚本既不测量实际 TCP 段长，也没有执行生产授权或持久化转账。

## 用同一条 TLS 连接分两批发送和确认

[第 106 章](../../specs/106-transfer-session.md)仍用上面的五帧。先发序号 7、8 两笔，
共 6,854 字节。客户端收到并逐字节核对 A 回执后，才送出其余 10,281 字节。
其中序号 7 和 8 是重试，只有序号 9 首次入账。收到 B 回执时，客户端的写端仍保持打开。

在仓库根目录运行，保持源码静止。沿用上节工具和临时证书要求，留出本机端口 39476。
只启动一个客户端，服务器只接收一次连接。服务器用 `input` 把解密后的字节交给 Rust，
用 `answer` 把回执送回同一连接。客户端通过描述符 4 写入，通过描述符 5 读取。
接收命令会编译测试程序。脚本给每次读取回执预留 75 秒，Rust 测试子进程自身另限 30 秒。
默认使用内存账本。若先在当前终端执行 `export QG_SESSION_MODE=durable`，同一脚本会走
[第 108 章](../../specs/108-durable-session.md)的临时文件和重启复核流程。完成后执行 `unset QG_SESSION_MODE`。

```bash
bash <<'QGSESSIONTLS'
set -euo pipefail
mode=${QG_SESSION_MODE-receive}
case "$mode" in
  receive|durable) ;;
  *) exit 2 ;;
esac
umask 077
unset SSLKEYLOGFILE
export CARGO_NET_OFFLINE=true
work=$(mktemp -d)
server="" receiver="" client=""
cleanup_session_lab() {
  for child in "$client" "$server" "$receiver"; do
    if [ -n "$child" ]; then
      kill "$child" 2>/dev/null || true
      wait "$child" 2>/dev/null || true
    fi
  done
  for file in "$work"/*; do
    if [ -e "$file" ]; then unlink "$file"; fi
  done
  rmdir "$work"
}
trap cleanup_session_lab EXIT
run_session_lab() {
  timeout -k 5s 90s cargo xtask transfer send >"$work/frames"
  test "$(wc -c <"$work/frames")" -eq 17135
  printf '%s\n' 'QG106 A applied=2 duplicates=0 state=[500, 1800, 9]' >"$work/A"
  printf '%s\n' 'QG106 B applied=1 duplicates=2 state=[0, 2300, 10]' >"$work/B"
  timeout 15s openssl req -new -x509 -quiet -newkey ed25519 -noenc -days 1 -subj /CN=localhost \
    -addext 'subjectAltName=DNS:localhost' -keyout "$work/key.pem" -out "$work/site.pem"

  address=127.0.0.1:39476
  mkfifo "$work/input" "$work/answer" "$work/send" "$work/read"
  timeout -k 5s 110s cargo xtask session "$mode" <"$work/input" >"$work/answer" &
  receiver=$!
  timeout -k 5s 105s openssl s_server -quiet -ign_eof -accept "$address" -naccept 1 \
    -cert "$work/site.pem" -key "$work/key.pem" -num_tickets 0 -tls1_3 \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 \
    <>"$work/answer" >"$work/input" &
  server=$!
  sleep 1
  kill -0 "$server"
  timeout -k 5s 95s openssl s_client -brief -no_ign_eof -nocommands -max_send_frag 1024 \
    -connect "$address" -servername localhost -verify_hostname localhost -verify_return_error \
    -CAfile "$work/site.pem" -no-CApath -no-CAstore -tls1_3 \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 \
    <"$work/send" >"$work/read" 2>"$work/client.log" &
  client=$!
  exec 4>"$work/send" 5<"$work/read"
  read_receipt() {
    local size
    size=$(wc -c <"$work/$1")
    timeout 75s dd bs=1 count="$((size))" <&5 >"$work/$1.got" 2>"$work/dd.log"
    cmp "$work/$1" "$work/$1.got"
  }
  head -c 6854 "$work/frames" >&4
  read_receipt A
  tail -c 10281 "$work/frames" >&4
  read_receipt B
  exec 4>&-
  timeout 10s head -c 1 <&5 >"$work/end"
  test ! -s "$work/end"
  exec 5<&-
  wait "$client"
  client=""
  wait "$server"
  server=""
  wait "$receiver"
  receiver=""
  grep -Fx 'Protocol version: TLSv1.3' "$work/client.log"
  grep -Fx 'Verification: OK' "$work/client.log"
  grep -Fx 'Negotiated TLS1.3 group: X25519MLKEM768' "$work/client.log"
  grep -Fx 'Ciphersuite: TLS_AES_256_GCM_SHA384' "$work/client.log"
  cat "$work/A.got" "$work/B.got"
}
run_session_lab </dev/null
QGSESSIONTLS
```

客户端应报告 TLS 1.3、证书校验通过、指定混合组和密码套件。脚本最后打印两行实际回执。
A 回执含换行共 52 字节，B 回执共 51 字节。只要 A 回执缺失或内容不符，客户端就停止发送。
两次比较均通过后才关闭写端，并检查多余输出和三个进程的退出状态。任何一步失败都不能认定
本次会话成功。可在脚本副本中把预期 A 行的 `applied=2` 改为 `applied=9`，核对第一次
`cmp` 就会失败，B 批不会发出。

这里的分界由双方预置的帧数决定，与 TCP 分段、TLS 记录边界和连接关闭无关。
TLS 只验证服务器身份，交易按预置的 ML-DSA-65 公钥逐笔验签。两行回执只报告本次会话中
的合成账本结果。两种模式下都不能用回执证明真实款项已持久化或在下次命令中恢复这份账本。
