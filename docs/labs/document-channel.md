# 在本机 TLS 1.3 连接中传送公开文件

沿用[签名交易流](secure-channel.md)中的独立 OpenSSL 进程。
[第 084 章](../../specs/084-document-pipe.md)只传原文，接收方在独立可信的工作树里
已经持有分离签名和公钥指纹。这里没有客户端证书。临时 Ed25519 证书用于确认服务器，
X25519MLKEM768 用于协商密钥，ML-DSA-65 签名用于核对文件。三者各自验证不同的条件。
实验的两个端点使用同一本地用户，只传非敏感样本。临时目录中的解密结果没有静态加密。

在源码根目录运行。需要 Bash、GNU timeout、支持读写打开 FIFO 的环境、已备好的工具依赖和
OpenSSL 3.5.9。让 PATH 中的 `openssl` 与 `OPENSSL_DIR/bin/openssl` 指向同一安装。
本机 39481–39483 端口须空闲。实验只监听 127.0.0.1。运行中不要修改源码、向量或暂存区。
命令依赖[客户端诊断](https://docs.openssl.org/3.5/man1/openssl-s_client/)和
[服务器选项](https://docs.openssl.org/3.5/man1/openssl-s_server/)，其他版本的输出可能不同。

每次把最多 1,024 字节明文装入一条
[TLS 记录](https://docs.openssl.org/3.5/man3/SSL_CTX_set_split_send_fragment/)。
这不规定 TCP 分段或路径 MTU。接收工具以 4,093 字节缓冲读取文件，
不依赖 TLS 记录边界。1,048,583 字节能在一条连接中传完。

```bash
bash <<'QGFILETLS'
set -euo pipefail
umask 077
unset SSLKEYLOGFILE
export CARGO_NET_OFFLINE=true
work=$(mktemp -d)
server=""
cleanup_document_lab() {
  if [ -n "$server" ]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  for file in "$work"/*; do
    if [ -e "$file" ]; then unlink "$file"; fi
  done
  rmdir "$work"
}
trap cleanup_document_lab EXIT
openssl version
cargo xtask document send >"$work/full"
test "$(wc -c <"$work/full")" -eq 1048583
head -c 1048582 "$work/full" >"$work/short"
{ cat "$work/short"; printf '\376'; } >"$work/changed"
printf '%s\n' 'bytes=1048583 sha3-256=d9542bce32262862324917319f770b27586806d3a7260cfd2a351576182070c6' >"$work/expected"
openssl req -new -x509 -quiet -newkey ed25519 -noenc -days 1 -subj /CN=localhost \
  -addext 'subjectAltName=DNS:localhost' -keyout "$work/key.pem" -out "$work/site.pem"
mkfifo "$work/control"
exec 3<>"$work/control"
document_client() {
  timeout 15s openssl s_client -brief -no_ign_eof -nocommands -max_send_frag 1024 \
    -connect "$address" -servername localhost -verify_hostname "$1" -verify_return_error \
    -CAfile "$work/site.pem" -no-CApath -no-CAstore -tls1_3 \
    -groups "$2" -ciphersuites TLS_AES_256_GCM_SHA384
}
port=39481
for delivery in full short changed; do
  address=127.0.0.1:$port
  port=$((port+1))
  count=1
  if [ "$delivery" = full ]; then count=3; fi
  timeout 45s openssl s_server -quiet -ign_eof -accept "$address" -naccept "$count" \
    -cert "$work/site.pem" -key "$work/key.pem" -num_tickets 0 -tls1_3 \
    -groups X25519MLKEM768 -ciphersuites TLS_AES_256_GCM_SHA384 \
    <&3 >"$work/received" 2>"$work/server.log" &
  server=$!
  sleep 1
  kill -0 "$server" || { cat "$work/server.log"; exit 1; }
  if [ "$delivery" = full ]; then
    rc=0
    document_client wrong.invalid X25519MLKEM768 </dev/null 2>"$work/client.log" || rc=$?
    test "$rc" -eq 1
    grep -F 'num=62:hostname mismatch' "$work/client.log"
    rc=0
    document_client localhost X25519 </dev/null 2>"$work/client.log" || rc=$?
    test "$rc" -eq 1
    grep -F 'no suitable key share' "$work/server.log"
  fi
  document_client localhost X25519MLKEM768 <"$work/$delivery" 2>"$work/client.log" || {
    cat "$work/client.log"; exit 1;
  }
  wait "$server"
  server=""
  grep -F 'Verification: OK' "$work/client.log"
  grep -F 'Negotiated TLS1.3 group: X25519MLKEM768' "$work/client.log"
  grep -F 'Ciphersuite: TLS_AES_256_GCM_SHA384' "$work/client.log"
  cmp "$work/$delivery" "$work/received"
  printf '%s ' "$delivery"
  wc -c <"$work/received"
  rc=0
  cargo xtask document receive <"$work/received" >"$work/report" 2>"$work/error" || rc=$?
  if [ "$delivery" = full ]; then
    test "$rc" -eq 0
    cmp "$work/expected" "$work/report"
    cat "$work/report"
  else
    test "$rc" -eq 1
    test ! -s "$work/report"
    if [ "$delivery" = short ]; then
      grep -F 'unexpected end of file' "$work/error"
    else
      grep -F 'invalid ML-DSA-65 document signature' "$work/error"
    fi
  fi
done
QGFILETLS
```

先核对主机名错误和没有共同密钥协商组时连接都失败。三个有效连接的证书、协商组和
套件均须符合预期。每次传输后逐字节比较两端文件，确保以下差异发生在发送前。

| 发给 TLS 的内容 | 传输结果 | 文件接收结果 |
| --- | --- | --- |
| 完整原文 | 1,048,583 字节 | 退出 0，完整输出 88 字节报告 |
| 少末字节 | 1,048,582 字节 | 退出 1，提前 EOF，标准输出为空 |
| 末字节由 ff 改为 fe | 1,048,583 字节 | 退出 1，签名无效，标准输出为空 |

本例验证了发送者确实发送这些内容时的接收结果。接收进程只在 TLS 进程退出成功、
协商条件通过且本地文件对照一致之后运行。密钥、身份和连接都由外部工具管理。
Rust 核心库未获得任何 TLS 凭据。实际部署还须独立确认信任锚、设备时钟、吊销和传输超时。
文件接收命令不负责安装，持久化条件见[第 083 章](../../specs/083-document-store.md)。
