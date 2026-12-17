# PQ-Ready：网站后量子就绪检测器

[English](README.en.md)

输入一批网站域名，检测每个网站离后量子迁移还差多远，给出 100 分制评分和一份带图的报告。

269 个知名网站每周的检测结果：<https://linke090605.github.io/pq-ready/>

量子计算机一旦能破解 RSA 和椭圆曲线，今天被录下来的加密流量就能被解开（“先存后解”）。防这个要靠后量子密钥交换，而它只能在 TLS 1.3 上用。PQ-Ready 检测四件事：

| 检测项     | 怎么测                                           | 分值  |
| ------- | --------------------------------------------- | --- |
| 后量子密钥交换 | 只提供后量子混合组（X25519MLKEM768 等 3 个），看 TLS 1.3 握手能不能成功 | 50  |
| TLS 1.3 | 强制用 TLS 1.3 握手一次                              | 20  |
| 证书有效期   | ≤ 47 天 20 分，≤ 100 天 15 分，≤ 200 天 8 分          | 20  |
| 证书密钥    | EC ≥ 256 位或 RSA ≥ 3072 位 10 分，RSA-2048 5 分    | 10  |

等级：A ≥ 85，B 65–84，C 40–64，D < 40。

## 示例结果

2026 年 12 月 11 日，从美国扫描 269 个网站（全球热门 47、金融 50、大学 72、美国政府 50、中国网站 50，清单和每一类的选法见 `targets/survey.txt`）：

- 180 个（67%）支持后量子密钥交换，225 个（84%）支持 TLS 1.3。等级：A 81 个，B 99 个，C 2 个，D 87 个。
- 各类差别很大：金融 46 / 50，美国政府 43 / 50，全球热门 35 / 47，大学 48 / 72，中国网站 8 / 50。
- 支不支持，主要看网站放在哪个平台上。Akamai、Cloudflare、CloudFront、Fastly 上一共 162 个网站，开了 TLS 1.3 的 147 个全部支持。腾讯云、网宿、阿里云上一共 26 个，只有 1 个支持。没认出平台的 52 个（多半是自己搭的服务器）里，13 个支持。
- 180 个用的全是 X25519MLKEM768。握手签名和 268 张证书的公钥全是 RSA 或椭圆曲线：密钥交换已经在迁移，签名还没开始。
- 结果和从哪里测有关。中国网站里支持的 8 个，有 4 个从美国访问时走的是 Akamai。www.mi.com 在 12 月 9 日那次扫描里走的是网宿，不支持；这次走的是 Akamai，支持。
- 测哪个主机名也有关系。12 月 9 日用 50 个网站试过：只测根域名（比如 stanford.edu），23 个支持；测主站（www.stanford.edu），36 个支持。所以工具会在 X 和 www.X 之间跟着跳转。

![各类网站对比](docs/sample/categories.png)

![按 CDN 和托管平台看](docs/sample/platforms.png)

完整的示例报告：[docs/sample/report.md](docs/sample/report.md)（[English](docs/sample/report.en.md)）

## 5 分钟跑起来（macOS）

需要 Homebrew 和 Python 3.10 以上。Mac 自带的 `openssl` 是 LibreSSL，测不了后量子算法，所以要另装 OpenSSL 3.5 以上。

```bash
brew install openssl@3
python3 -m venv --copies .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m pqready doctor
python -m pqready scan targets/sample.txt -o results.csv
python -m pqready report results.csv -o reports/
```

后三条依次是：自检（OpenSSL 对不对，试测一个网站）、扫 8 个示例网站（十几秒）、生成 `reports/report.md` 和图。

也可以用 `bash setup_mac.sh` 一次做完安装、建环境和自检。

Linux：系统自带的 `openssl` 是 3.5 以上就能直接用（Debian 13 是这样）；也可以用环境变量 `PQREADY_OPENSSL` 指定一个。每周的自动扫描就是在 Linux 上跑的。

## 用法

```bash
python -m pqready scan 清单文件 -o results.csv
python -m pqready report results.csv -o reports/
python -m pqready report results.csv -o reports/ --lang en
python -m pqready site results.csv -o _site
python -m pqready doctor [网站]
```

- `report` 加 `--lang en` 出英文版：`report.en.md`，图的文件名也多一个 `.en`。
- `scan` 加 `--history 目录`，扫完会在里面留一份按日期命名的结果；`report` 加同一个 `--history 目录`，报告里就多一节趋势。
- `site` 把结果做成一个网页 `_site/index.html`，中英文可以切换。加 `--history 目录` 多出趋势和“和上一次扫描相比”；不给结果文件时，用历史目录里最新的一份。
- `doctor` 做环境自检，并把一个网站的握手原始输出存成 `doctor.txt`。握手不成的网站会多换几种方式各试一次，方便看卡在哪一步。

清单文件一行一个主机名：

```text
# 井号后面是注释
[科技]                # 方括号是分类，报告会按分类对比；可以不写
www.google.com
github.com
[本地测试]
localhost:8443        # 可以带端口
```

清单里写根域名或带 www 的主站都行。根域名往往由另一台服务器应答，所以工具会先访问一次首页，如果它在 X 和 www.X 之间跳转就跟过去，后面测的都是落脚的那个主机（结果里的 `scanned_host` 一栏）。X 自己解析不了、或者既不给页面也不跳转时，也会看一眼 www.X。跳去别的主机名（登录页、海外站）不跟，只把那个名字记在 `redirect` 一栏；主站是别的子域名时（比如 home.treasury.gov），清单里要直接写它。`targets/survey.txt` 是示例结果用的 269 个网站，`targets/sites50.txt` 是最早用的 50 个。

`results.csv` 每个网站一行：实际测的主机和 IP 地址（`ip`；握手没回应而被跳过的地址在 `ip_skipped`）、认出来的 CDN 或托管平台和依据（DNS 别名、Server 和 Via 响应头）、四项检测结果、协商出的密钥交换组、握手签名算法、对带后量子密钥的 ClientHello 有没有回应、证书和证书链、分数和等级。`error` 一栏非空，说明有步骤没测成（比如握手超时），那一项按不支持算，值得单独复查。连不上的网站不打分，原因也写在这一栏。

## 它是怎么测的

每个网站做三件事，都是浏览器平常会做的，网站之间至少间隔 1 秒：

1. 访问一次首页，只读响应头。在 X 和 www.X 之间跟着跳转，找到访问者最后落在的主机；同时拿到证书链和协议版本，并按 DNS 名字和响应头认 CDN。连不上时等几秒再试一次。
2. 用 `openssl s_client -tls1_3` 握手，ClientHello 和新版浏览器一样带后量子和传统两种 key share。成功就是支持 TLS 1.3，并记下协商出的密钥交换组和握手签名算法。
3. 再只提供后量子混合组握手一次（X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024）。握手成功就说明服务器至少支持其中一个。

一个域名常有好几个 IP 地址，背后是不同的服务器。第 1 步如果某个地址连得上、但 TLS 握手等不到回应，就换下一个地址，试到第 4 个还是这样就放弃。第 2、3 步连的都是第 1 步握上手的那个地址，所以一行结果测的始终是同一台服务器。

握手没成功时，先分清是“不支持”还是“没测成”：

- 能确定不支持的，算“不支持”：服务器回了 TLS alert；访问首页时 TLS 1.3 也在候选里，服务器却选了旧版本；默认握手通，只换成后量子组就不通（对方关连接，或者重置、不回应，并且再做一次默认握手对照仍然通）。
- 说不清是不支持还是网络问题的，算“没测成”：那一项按不支持算，原因记进 `error`。
- 第 1 步访问首页时协商出的就是 TLS 1.3，就算第 2 步没握成，也按支持 TLS 1.3 算，并在 `error` 里注明。

有的服务器对带后量子密钥的 ClientHello 干脆不回应，只带传统组的才有回应（新版浏览器默认就会带后量子密钥）。这种网站记在 `pq_hello` 一栏；访问首页那一步遇到这种情况，也会换成只带传统组的 ClientHello 再试。示例结果的 269 个网站里，没有一个被记成这种情况。

## 结果的局限

- 只在 X 和 www.X 之间跟跳转（比如 stanford.edu 到 www.stanford.edu）。跳去别的子域名或别的域名都不跟。
- 网站放在 CDN 后面时，测到的是 CDN 节点，不一定是网站自己的服务器。CDN 先按 DNS 最终指向的名字认，看不出来再看响应头；认不出来不等于没有。
- 结果取决于什么时候测、从哪里测：很多网站按访问者的位置分配节点。
- 一个域名有好几个地址时，一次只测其中一个（`ip` 一栏），别的地址上的服务器配置可能不一样。
- 只认上面三个混合组。
- 支持后量子密钥交换不等于“后量子安全”：证书和握手签名现在都还是经典算法。

## 测试

```bash
bash tests/local_servers.sh
python -m pytest -q
```

第一条在一个终端里起四台本地测试服务器（支持后量子 / 只有 TLS 1.3 / 只有 TLS 1.2 / 另一个后量子混合组），第二条在另一个终端跑全部测试。不开测试服务器时有几条会跳过。

每次往 `master` 推送代码，GitHub Actions 也会在一个带 OpenSSL 3.5 和 PostgreSQL 的容器里把全部测试跑一遍，一条都不跳过（`.github/workflows/image.yml`）。

## 每周自动扫描

`.github/workflows/weekly-scan.yml` 让 GitHub 每周一自动扫一次 `targets/survey.txt`：

- 结果存进 `history/`，一次扫描一个按日期命名的文件；
- 最新的中英文报告和图存进 `docs/latest/`，报告里有趋势图；
- 然后提交回仓库。也可以在 GitHub 的 Actions 页面手动跑一次。

这个任务从 GitHub 的服务器（美国）发起扫描，和在自己电脑上扫的结果可能略有不同。`history/` 只让它来写，趋势图里每个点的条件才一样。

## 公开网页

最新一次自动扫描的结果在 <https://linke090605.github.io/pq-ready/>。一个点是一个网站，可以按类别或按平台分组；下面的表格可以搜索、筛选、排序，点一个网站能看到它的握手和证书细节。

`.github/workflows/site.yml` 负责发布：往 master 推送之后、每周扫描跑完之后，它用 `history/` 里最新的结果现做一个 `index.html`，发到 GitHub Pages。网页不提交回仓库。仓库的 Settings → Pages 里，Source 要选 GitHub Actions。

在自己电脑上预览：

```bash
python -m pqready site results.csv -o _site
open _site/index.html
```

- 网页只有这一个文件，不引用外部的脚本、字体或图片；生成它只用 Python 标准库。
- 连的是哪个 IP 不放进网页。
- Server 响应头、证书签发者这类字符串是对方服务器说了算的。网页里一律当纯文字显示，并且用内容安全策略只放行自带的那一份脚本和样式。

## 监控服务（内测，正在做）

目标：登录后添加自己的域名，定期检测，有变化发邮件提醒。现在做到的：登录和“我的域名”，在 <https://linke090605.github.io/pq-ready/app/>；还有当场检测任意一个网站的检测服务（见下面，部署好之后才会出现在页面上）。定时检测和邮件提醒还没做。

- 网页是 `pqready/page/` 里的 `app.html`、`app.css`、`app.js`，由 `site` 命令生成到 `_site/app/index.html`。项目根目录有 `site.config.json` 时才生成。
- 账号和数据放在 Supabase。表结构和权限规则在 `supabase/schema.sql`。
- 邀请制：只有 `invites` 表里的邮箱能添加域名，每个账号最多 20 个。

谁能看到、改到哪些数据，由数据库的行级安全策略把关，不靠网页。`tests/test_schema.py` 会起一个临时的 PostgreSQL，把这些规则逐条试一遍；本机没装 PostgreSQL 时这组测试跳过。

搭建步骤：

1. 在 supabase.com 建一个项目。
2. 在 SQL Editor 里运行 `supabase/schema.sql`。
3. 在 Table Editor 的 `invites` 表里加上允许使用的邮箱，全部小写。
4. 在 GitHub 的 Settings → Developer settings → OAuth Apps 新建一个应用：Homepage URL 填网站地址，Authorization callback URL 填 `https://<项目编号>.supabase.co/auth/v1/callback`。
5. 在 Supabase 的 Authentication → Sign In / Providers → GitHub 里打开开关，填上一步得到的 Client ID 和 Client Secret。
6. 在 Supabase 的 Authentication → URL Configuration 里，Site URL 和 Redirect URLs 都填 `https://linke090605.github.io/pq-ready/app/`，结尾的斜杠不能少。
7. 把 `site.config.example.json` 复制成 `site.config.json`，填上项目地址和 publishable key，提交、推送。

`site.config.json` 里只能放 publishable key。它本来就是公开的，能做什么受上面那些规则限制。secret key（和旧式的 service_role）能绕过所有规则：放进去的话，`site` 命令会拒绝生成网页。

网页和数据库通信用的是 Supabase 官方的浏览器库（MIT 许可），文件放在 `pqready/page/vendor/`，不从别的网站加载；`site` 命令会核对它的校验值。

### 检测服务

登录并且在内测名单里的人，在“我的域名”那一页输入一个公网域名，当场检测，结果的样子和公开网页里每个网站的详情一样。

- 接口只有一个：`POST /v1/check`，请求体 `{"host": "example.com"}`，请求头带登录后拿到的令牌。代码在 `pqready/service.py`。
- 谁能用：服务带着这个人的令牌去调数据库里的 `is_invited()`。令牌是假的，数据库会拒绝；不在名单里，它返回 false。服务手里只有 publishable key，没有任何能绕过权限检查的密钥，也不往数据库里写。
- 测什么：只测公网上的网站（`pqready/guard.py`）。每次连接之前核对域名解析出的全部地址，内网、本机、云平台内部地址一个都不连；只连 443 和 80 端口；核对过的地址直接拿去连，不再解析第二遍。
- 用多少：每人每分钟最多 10 次、每天 200 次；同一个网站 10 分钟内不重复检测；同时最多检测 3 个网站；一次检测最多等 1 分钟。
- 谁能调：浏览器里只有本项目的网页能调用（CORS 只放行 `https://linke090605.github.io`）。

在自己电脑上试：

```bash
python -m pqready serve
curl http://127.0.0.1:8080/healthz
```

正式运行是一个容器（`Dockerfile`：Debian 13 + Python 3.14 + OpenSSL 3.5，用 gunicorn，不以 root 身份运行）。`.github/workflows/image.yml` 在每次推送后跑测试、构建镜像、启动它试一遍，没问题才推到 `ghcr.io/linke090605/pq-ready`。容器部署在 Azure Container Apps，没人用的时候缩到零。服务不在 GitHub Actions 里跑：GitHub 的条款不允许拿 Actions 当服务器用，Actions 在这里只负责测试和发布镜像。

部署好之后，把服务的地址填进 `site.config.json` 的 `api_url`（只写 `https://主机名`），推送；“我的域名”那一页就会出现“检测”按钮，页面的内容安全策略也只多放行这一个地址。

## 负责任使用

只做和浏览器访问一样的事：每个网站请求首页（只读响应头，跳转最多跟 5 次），做几次普通的 TLS 握手。不做漏洞扫描或端口扫描，不扫内网，每个网站之间至少间隔 1 秒。

检测服务多几条限制，因为检测谁是使用的人说了算：只有受邀的人能用，只测公网上的网站，每人限速，同一个网站 10 分钟内只测一次。

## 项目结构

```text
pqready/
  __main__.py   命令行入口
  web.py        访问首页：找到主站，拿证书链和响应头，认 CDN
  probe.py      调用 openssl s_client 做握手检测
  cert.py       解析证书和证书链
  score.py      评分规则
  scan.py       批量扫描：限速、失败记录原因、写 CSV
  report.py     Markdown 报告和图
  site.py       生成公开网页
  page/         网页的模板、样式、脚本（page.* 是公开网页，app.* 是“我的域名”，detail.js 是两边共用的检测结果显示）
  doctor.py     环境自检
  guard.py      检测服务的安全检查：只连公网地址
  service.py    检测服务：登录的人当场检测一个网站
  wsgi.py       检测服务正式运行时的入口
tests/          测试和本地测试服务器脚本
targets/        域名清单：sample.txt（8 个）、sites50.txt（50 个）、survey.txt（269 个，每一类都写了来源和选法）
history/        每周自动扫描的结果，一次一个文件
docs/latest/    最新一次自动扫描的报告
docs/sample/    示例报告
.github/workflows/weekly-scan.yml   每周自动扫描
.github/workflows/site.yml          发布公开网页
.github/workflows/image.yml         跑全部测试，构建并发布检测服务的容器镜像
supabase/schema.sql                 监控服务的表结构和权限规则
site.config.example.json            监控服务配置的样子（复制成 site.config.json 再填）
Dockerfile、gunicorn.conf.py        检测服务的容器镜像和运行方式
requirements-server.txt             容器里要装的包，带校验值（由 requirements-server.in 生成）
```

## 关于

这是一个黑客松项目。代码和测试由 Claude（Anthropic 的 AI 助手）编写；作者负责手动实验、运行测试和扫描、结论和演示。
