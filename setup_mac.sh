#!/usr/bin/env bash
# 第 0 周一键准备：装 OpenSSL 3.5+、建 Python 环境、跑测试、初始化 Git、跑本地检查点
# 用法：bash setup_mac.sh
cd "$(dirname "$0")" || exit 1

echo "== 1/5 OpenSSL =="
if ! command -v brew >/dev/null 2>&1; then
  echo "没找到 Homebrew：先按 https://brew.sh 的说明安装，再重跑本脚本"
  exit 1
fi
brew list openssl@3 >/dev/null 2>&1 || brew install openssl@3
OPENSSL="$(brew --prefix openssl@3)/bin/openssl"
case "$("$OPENSSL" version | awk '{print $2}')" in
  3.[0-4].*) brew upgrade openssl@3 ;;
esac
"$OPENSSL" version

echo "== 2/5 Python 环境 =="
[ -d .venv ] || python3 -m venv --copies .venv || exit 1
. .venv/bin/activate
pip install -q --upgrade pip
pip install -q -r requirements.txt || exit 1
python --version

echo "== 3/5 单元测试（本地测试服务器还没开，有几条 skipped 是正常的）=="
python -m pytest -q 2>&1 | tail -1

echo "== 4/5 Git =="
if [ -d .git ]; then
  echo "已经初始化过，跳过"
else
  { git init -q && git config core.fileMode false && git add . &&
    git commit -qm "init: project skeleton" && echo "已完成首次提交"; } ||
    echo "提交失败：先运行 git config --global user.name 和 git config --global user.email"
fi

echo "== 5/5 本地测试服务器检查点 =="
PQREADY_OPENSSL="$OPENSSL" bash tests/local_servers.sh > /tmp/pqready_servers.log 2>&1 &
SRV=$!
sleep 3
grep -E "已启动|启动失败" /tmp/pqready_servers.log
check() {
  port=$1
  shift
  out=$("$OPENSSL" s_client -connect "localhost:$port" -servername localhost -tls1_3 "$@" </dev/null 2>&1)
  code=$?
  echo "$port $* → 退出码 $code | $(echo "$out" | grep -E '^New,' | head -1) | $(echo "$out" | grep -E 'Negotiated TLS1.3 group|Server Temp Key' | head -1)"
}
check 8443 -groups X25519MLKEM768
check 8444 -groups X25519MLKEM768
check 8445
kill "$SRV" 2>/dev/null
wait "$SRV" 2>/dev/null
echo "全部完成。"
