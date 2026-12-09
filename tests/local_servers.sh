#!/usr/bin/env bash
# 本地起四台测试服务器，用来验证检测结果对不对：
#   8443：TLS 1.3，支持 X25519MLKEM768      应判为：TLS 1.3 支持，后量子支持
#   8444：TLS 1.3，只有传统组（X25519、P-256）应判为：TLS 1.3 支持，后量子不支持
#   8445：只有 TLS 1.2                       应判为：TLS 1.3 不支持，后量子不支持
#   8446：TLS 1.3，支持 SecP256r1MLKEM768   应判为：后量子支持（用的是另一个混合组）
# 按 Ctrl+C 一起关掉。

OPENSSL="${PQREADY_OPENSSL:-$(brew --prefix openssl@3 2>/dev/null)/bin/openssl}"
if [ ! -x "$OPENSSL" ]; then
  echo "找不到 OpenSSL：先 brew install openssl@3，或设置 PQREADY_OPENSSL" >&2
  exit 1
fi
echo "使用 $("$OPENSSL" version)"

CERT_DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$CERT_DIR"
if [ ! -f "$CERT_DIR/cert.pem" ]; then
  "$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$CERT_DIR/key.pem" -out "$CERT_DIR/cert.pem" \
    -days 30 -noenc -subj "/CN=localhost" 2>/dev/null || {
    echo "生成测试证书失败" >&2
    exit 1
  }
fi

SERVERS=""  # 记录 "端口:进程号"
cleanup() {
  for item in $SERVERS; do kill "${item##*:}" 2>/dev/null; done
}
trap cleanup EXIT INT TERM

start() {
  # $1 = 端口，其余参数 = 额外的 s_server 选项
  port="$1"
  shift
  "$OPENSSL" s_server -accept "$port" -cert "$CERT_DIR/cert.pem" -key "$CERT_DIR/key.pem" \
    -www -quiet "$@" &
  SERVERS="$SERVERS $port:$!"
}

start 8443 -tls1_3 -groups X25519MLKEM768:X25519
start 8444 -tls1_3 -groups X25519:P-256
start 8445 -tls1_2
start 8446 -tls1_3 -groups SecP256r1MLKEM768:X25519

sleep 1
echo
for item in $SERVERS; do
  if kill -0 "${item##*:}" 2>/dev/null; then
    echo "  ${item%%:*} 已启动"
  else
    echo "  ${item%%:*} 启动失败（8443 失败通常是 OpenSSL 低于 3.5）"
  fi
done
cat <<EOF

另开一个终端，逐条试：
  $OPENSSL s_client -connect localhost:8443 -servername localhost -tls1_3 -groups X25519MLKEM768 </dev/null
  $OPENSSL s_client -connect localhost:8444 -servername localhost -tls1_3 -groups X25519MLKEM768 </dev/null
  $OPENSSL s_client -connect localhost:8445 -servername localhost -tls1_3 </dev/null
每条之后运行 echo \$? 看退出码，并记下输出里的关键字样。按 Ctrl+C 结束。
EOF
wait
