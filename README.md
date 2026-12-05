# PQ-Ready：网站后量子就绪检测器

输入一批网站域名，检测每个站点离后量子迁移还差多远：是否支持 TLS 1.3、能否协商混合后量子密钥交换（X25519MLKEM768）、证书用的什么密钥、证书多久换一次，最后给出 100 分制评分和一份报告。

> 状态：立项中（2026-12）。核心代码按寒假周计划逐步完成。

## 准备环境（macOS）

Mac 自带的 `openssl` 命令是旧版 LibreSSL，测不了后量子算法，需要另装 OpenSSL 3.5 以上：

```bash
brew install openssl@3
$(brew --prefix openssl@3)/bin/openssl version   # 应显示 3.5 或更高

python3 -m venv --copies .venv && source .venv/bin/activate
pip install -r requirements.txt
```

程序默认使用 `$(brew --prefix openssl@3)/bin/openssl`，也可以用环境变量 `PQREADY_OPENSSL` 指定路径。

## 用法

```bash
python -m pqready scan targets/sample.txt -o results.csv   # 扫描
python -m pqready report results.csv -o reports/           # 出报告
```

## 本地测试

```bash
bash tests/local_servers.sh   # 起三台测试服务器：8443 支持后量子 / 8444 只有 TLS 1.3 / 8445 只有 TLS 1.2
pytest                        # 跑单元测试
```

## 评分规则（满分 100）

| 检测项 | 分值 |
| --- | --- |
| 后量子密钥交换（X25519MLKEM768） | 50 |
| TLS 1.3 | 20 |
| 证书有效期：≤ 47 天 20 分，≤ 100 天 15 分，≤ 200 天 8 分 | 20 |
| 证书密钥：EC ≥ 256 位或 RSA ≥ 3072 得 10 分，RSA-2048 得 5 分 | 10 |

等级：A ≥ 85，B 65–84，C 40–64，D < 40。

## 负责任使用

只做和浏览器访问一样的普通 TLS 握手：不做漏洞扫描或端口扫描，不扫内网，每个域名之间至少间隔 1 秒。

## 项目结构

```text
pqready/
  __main__.py   命令行入口
  probe.py      调用 openssl s_client 做握手检测
  cert.py       取回并解析证书
  score.py      评分规则
  scan.py       批量扫描：限速、超时、记录失败
  report.py     汇总表格和图表
tests/
  local_servers.sh   本地测试服务器
  test_score.py      评分规则的单元测试
targets/sample.txt   示例域名列表
```
