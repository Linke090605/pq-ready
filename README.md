# PQ-Ready：网站后量子就绪检测器

[English](README.en.md)

输入一批网站域名，检测每个网站离后量子迁移还差多远，给出 100 分制评分和一份带图的报告。

量子计算机一旦能破解 RSA 和椭圆曲线，今天被录下来的加密流量就能被解开（“先存后解”）。防这个要靠后量子密钥交换，而它只能在 TLS 1.3 上用。PQ-Ready 检测四件事：

| 检测项     | 怎么测                                           | 分值  |
| ------- | --------------------------------------------- | --- |
| 后量子密钥交换 | 只提供 X25519MLKEM768 这一个密钥交换组，看 TLS 1.3 握手能不能成功 | 50  |
| TLS 1.3 | 强制用 TLS 1.3 握手一次                              | 20  |
| 证书有效期   | ≤ 47 天 20 分，≤ 100 天 15 分，≤ 200 天 8 分          | 20  |
| 证书密钥    | EC ≥ 256 位或 RSA ≥ 3072 位 10 分，RSA-2048 5 分    | 10  |

等级：A ≥ 85，B 65–84，C 40–64，D < 40。

## 示例结果

2026 年 12 月 9 日，从美国扫描 50 个网站的主站（科技、金融、大学、美国政府、中国网站各 10 个）：

- 36 个（72%）支持后量子密钥交换，44 个（88%）支持 TLS 1.3。
- 等级：A 19 个，B 17 个，C 1 个，D 13 个。
- 50 张证书的公钥全是 RSA 或椭圆曲线：密钥交换已经在迁移，签名还没开始。
- 第一轮测的是根域名（比如 stanford.edu，而不是 www.stanford.edu），只有 23 个支持后量子密钥交换。根域名常常由另一台服务器应答，配置往往比主站旧。

![各类网站对比](docs/sample/categories.png)

完整的示例报告：[docs/sample/report.md](docs/sample/report.md)

## 5 分钟跑起来（macOS）

需要 Homebrew 和 Python 3.10 以上。Mac 自带的 `openssl` 是 LibreSSL，测不了后量子算法，所以要另装 OpenSSL 3.5 以上。

```bash
brew install openssl@3
python3 -m venv --copies .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m pqready scan targets/sample.txt -o results.csv   # 8 个网站，十几秒
python -m pqready report results.csv -o reports/           # 生成 reports/report.md 和三张图
```

也可以用 `bash setup_mac.sh` 一次做完安装、建环境和自检。

其他系统：把环境变量 `PQREADY_OPENSSL` 指向一个 3.5 以上的 `openssl`。目前只在 macOS 上完整测过。

## 用法

```bash
python -m pqready scan 清单文件 -o results.csv
python -m pqready report results.csv -o reports/
```

清单文件一行一个主机名：

```text
# 井号后面是注释
[科技]                # 方括号是分类，报告会按分类对比；可以不写
www.google.com
github.com
[本地测试]
localhost:8443        # 可以带端口
```

要写访问者实际用的主机名（通常带 www）。根域名往往由另一台服务器应答，测它会低估这个网站。`targets/sites50.txt` 是示例结果用的 50 个网站。

`results.csv` 每个网站一行：四项检测结果、证书信息、分数和等级。`error` 一栏非空，说明有步骤没测成（比如握手超时），那一项按不支持算，值得单独复查。连不上的网站不打分，原因也写在这一栏。

## 它是怎么测的

每个网站最多连 3 次，都是和浏览器一样的普通 TLS 握手，网站之间至少间隔 1 秒：

1. 用 Python 的 `ssl` 取回证书，读出公钥类型、长度和有效期。
2. 用 `openssl s_client -tls1_3` 握手，成功就是支持 TLS 1.3。
3. 再加上 `-groups X25519MLKEM768` 握手一次。客户端只提供这一个组，握手成功就说明服务器支持它。

握手失败分两种：服务器明确回绝（回了 TLS alert，或者第 3 步直接关连接）算“不支持”；超时、连接被重置算“没测成”，原因记进 `error`。

## 结果的局限

- 测的是清单里写的那个主机名，不跟着跳转走。
- 网站放在 CDN 后面时，测到的是 CDN 节点，不一定是网站自己的服务器。
- 结果取决于什么时候测、从哪里测：很多网站按访问者的位置分配节点。
- 只认 X25519MLKEM768 这一个混合组。
- 支持后量子密钥交换不等于“后量子安全”：证书和握手签名现在都还是经典算法。

## 测试

```bash
bash tests/local_servers.sh   # 终端 1：起三台本地测试服务器（支持后量子 / 只有 TLS 1.3 / 只有 TLS 1.2）
python -m pytest -q           # 终端 2：跑全部测试；不开测试服务器时有几条会跳过
```

## 负责任使用

只做和浏览器访问一样的普通 TLS 握手：不做漏洞扫描或端口扫描，不扫内网，每个网站之间至少间隔 1 秒。

## 项目结构

```text
pqready/
  __main__.py   命令行入口
  probe.py      调用 openssl s_client 做握手检测
  cert.py       取回并解析证书
  score.py      评分规则
  scan.py       批量扫描：限速、失败记录原因、写 CSV
  report.py     Markdown 报告和图
tests/          测试和本地测试服务器脚本
targets/        域名清单：sample.txt（8 个）、sites50.txt（50 个）
docs/sample/    示例报告
```

## 关于

这是一个黑客松项目。代码和测试由 Claude（Anthropic 的 AI 助手）编写；作者负责手动实验、运行测试和扫描、结论和演示。
