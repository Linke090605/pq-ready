"""生成公开网页：python -m pqready site [结果文件] -o _site --history history/

把一次扫描的结果（加上历史目录里以前的结果）做成一个 index.html。样式、脚本、数据都在这一个文件里，
不引用任何外部资源。

项目根目录有 site.config.json（监控服务的配置）时，再多生成一页 app/index.html：登录和“我的域名”。

这个模块只用 Python 标准库，生成网页的机器不用装 pandas 这些包。

两条规矩：
- 网页是公开的，只放打算公开的字段。连的是哪个 IP 不放。
- 扫到的字符串（Server 响应头、证书签发者等）是对方服务器说了算的，可能被故意写成一段 HTML。
  这里把数据里的尖括号转义掉，脚本里只用 textContent 往页面上放，再加一条内容安全策略兜底。
"""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from . import score

REPO = "https://github.com/Linke090605/pq-ready"
SITE_ORIGIN = "https://linke090605.github.io"  # 公开网页放在这个地址下；检测服务默认只接受从这里的网页发来的请求
PAGE = Path(__file__).parent / "page"  # page.html、page.css、page.js
MIN_PLATFORM_SITES = 3  # 网站数不到这个数的平台并成“其他平台”（和 report.py 一致）
MAX_CHANGE_SCANS = 26  # 变化记录只留最近这么多次扫描的
MAX_POINTS = [50, 20, 20, 10]  # 四项各自的满分：后量子密钥交换、TLS 1.3、证书有效期、证书密钥

CONFIG_FILE = "site.config.json"  # 监控服务的配置：Supabase 项目地址和公开密钥，检测服务部署好之后再加上它的地址
# “我的域名”那一页用 Supabase 官方的浏览器库和数据库通信。库文件放在仓库里，不从别的网站加载；
# 这里登记它的校验值，文件被改过就不生成网页。
VENDOR = PAGE / "vendor" / "supabase-js-2.120.1.min.js"
VENDOR_SHA256 = "cd6b2c20154d569a06b18f3e73493db0e2d59b2ae44dd8317a046a8613ca5246"

# 下面两张表和 report.py 里英文报告用的一样（tests/test_site.py 会核对）
CATEGORY_EN = {
    "全球热门": "Global top sites", "科技": "Tech", "金融": "Finance", "大学": "Universities",
    "美国政府": "US government", "中国网站": "Chinese sites",
}
ERRORS_EN = {  # 结果文件里的 error 是中文写的，英文页面里换成英文
    "连不上：": "could not connect: ", "域名解析失败": "DNS lookup failed", "拒绝连接": "connection refused",
    "连接被对方重置": "connection reset by peer", "连接被重置": "connection reset",
    "服务器回了 TLS alert": "the server sent TLS alert", "服务器没回应就断开了连接": "the server closed the connection without answering",
    "（握手失败）": " (handshake_failure)", "（协议版本不支持）": " (protocol_version)",
    "后量子握手：": "post-quantum handshake: ", "TLS 1.3 握手：": "TLS 1.3 handshake: ", "证书：": "certificate: ",
    "TLS 握手没完成：": "TLS handshake did not complete: ", "对方断开了连接": "the server closed the connection",
    "服务器没握手就关闭了连接（close_notify）": "the server closed the connection without a handshake (close_notify)",
    "OpenSSL 的握手没成功（": "the OpenSSL handshake failed (",
    "），但访问首页时用的就是 TLS 1.3，按支持算": "), but the home page visit used TLS 1.3, so it counts as supported",
    "超时（10 秒）": "timed out (10 s)", "超时": "timed out", "；": "; ",
}
PQ_SIGNATURES = ("mldsa", "ml-dsa", "slhdsa", "slh-dsa", "falcon", "dilithium", "sphincs")


# ---------- 读数据 ----------

def read_rows(path: str) -> list[dict]:
    """读一份扫描结果。早期的结果文件少几列，缺的列读出来是空字符串。"""
    with open(path, newline="", encoding="utf-8-sig") as f:
        return [_Row({k: (v or "") for k, v in row.items() if k}) for row in csv.DictReader(f)]


class _Row(dict):
    """缺的列当空字符串；has() 用来分清“这一列是空的”和“这份文件没有这一列”。"""

    def __missing__(self, key):
        return ""

    def has(self, key) -> bool:
        return key in self


def history_files(folder: str | None) -> list[tuple[str, str]]:
    """历史目录里按日期命名的结果文件：[(日期, 路径)]，按日期从早到晚。"""
    found = []
    for name in sorted(os.listdir(folder)) if folder and os.path.isdir(folder) else []:
        m = re.fullmatch(r"(\d{4}-\d\d-\d\d)\.csv", name)
        if m:
            found.append((m[1], os.path.join(folder, name)))
    return found


def state(row: dict) -> int:
    """0 有后量子密钥交换；1 有 TLS 1.3、没有后量子；2 没有 TLS 1.3；3 没测成。"""
    if row["score"] == "":
        return 3
    if row["pq_kex"] == "True":
        return 0
    return 1 if row["tls13"] == "True" else 2


def points(row: dict) -> list[int]:
    """四项各得几分（直接用 score.py 的规则，免得两边不一致）。"""
    result = score.SiteResult
    return [
        score.score(result(False, row["pq_kex"] == "True", None, None, None)),
        score.score(result(row["tls13"] == "True", False, None, None, None)),
        score.score(result(False, False, _int(row["cert_lifetime_days"]), None, None)),
        score.score(result(False, False, None, row["key_type"] or None, _int(row["key_bits"]))),
    ]


def _int(s: str) -> int | None:
    try:
        return int(float(s))
    except (TypeError, ValueError):
        return None


def _clip(s: str, limit: int) -> str:
    s = " ".join(s.split())  # 换行、制表符都压成一个空格
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _error_en(s: str) -> str:
    for zh, en in ERRORS_EN.items():
        s = s.replace(zh, en)
    return s


def _issuer(dn: str) -> str:
    """证书签发者只留机构名：CN=WE2,O=Google Trust Services,C=US → Google Trust Services。"""
    parts = dict(p.split("=", 1) for p in re.split(r"(?<!\\),", dn) if "=" in p)
    return (parts.get("O") or parts.get("CN") or dn).replace("\\,", ",")


# ---------- 把一次扫描整理成网页要的数据 ----------

def _groups(rows: list[dict], key) -> dict:
    """按 key(row) 分组，每组数出：测出结果的、有后量子的、有 TLS 1.3 的、没测成的。"""
    out: dict = {}
    for r in rows:
        g = out.setdefault(key(r), {"n": 0, "pq": 0, "t13": 0, "failed": 0})
        if r["score"] == "":
            g["failed"] += 1
            continue
        g["n"] += 1
        g["pq"] += r["pq_kex"] == "True"
        g["t13"] += r["tls13"] == "True"
    return out


def _share(g: dict) -> float:
    return g["pq"] / g["n"] if g["n"] else -1.0


def categories(rows: list[dict]) -> list[dict]:
    """每个分类一行，按后量子支持率从高到低。"""
    groups = _groups(rows, lambda r: r["category"])
    order = sorted(groups, key=lambda name: (-_share(groups[name]), name))
    return [{"id": name, "zh": name or "未分类", "en": CATEGORY_EN.get(name, name) or "Uncategorized", **groups[name]} for name in order]


def platforms(rows: list[dict]) -> list[dict]:
    """每个 CDN 或托管平台一行，按网站数从多到少；网站少的并成 _other，没认出来的（和没测成的）放最后。"""
    groups = _groups([r for r in rows if r["cdn"]], lambda r: r["cdn"])
    big = sorted((name for name in groups if groups[name]["n"] >= MIN_PLATFORM_SITES), key=lambda name: (-groups[name]["n"], name))
    out = [{"id": name, **groups[name]} for name in big]
    small = [r for r in rows if r["cdn"] and r["cdn"] not in big]
    if small:
        out.append({"id": "_other", **_groups(small, lambda r: "")[""]})
    unknown = [r for r in rows if not r["cdn"]]
    if unknown:
        out.append({"id": "_unknown", **_groups(unknown, lambda r: "")[""]})
    return out


def site_fields(row: dict) -> dict:
    """一个网站的检测结果里可以公开的那些字段。空的字段不写，省地方。

    公开网页里每个网站的记录用它；检测服务返回给“我的域名”那一页的也是这一份，两边显示的东西才对得上。
    连的是哪个 IP 不在里面。
    """
    s = state(row)
    e = {"h": row["host"], "pn": row["cdn"], "s": s}
    if row["scanned_host"] and row["scanned_host"] != row["host"]:
        e["sh"] = row["scanned_host"]
    error = _clip(row["error"], 200)
    if error:
        e["err"], e["err_en"] = error, _clip(_error_en(row["error"]), 200)
    if row["scanned_at"]:
        e["at"] = row["scanned_at"][:16].replace("T", " ")
    if s == 3:
        return {k: v for k, v in e.items() if v != ""}
    e.update({
        "g": row["grade"], "sc": int(row["score"]), "pts": points(row),
        "tv": row["tls_version"].replace("TLSv", ""), "pg": row["pq_group"], "dg": row["default_group"], "sa": row["sig_alg"],
        "kt": row["key_type"], "kb": _int(row["key_bits"]), "cv": row["curve"],
        "life": _int(row["cert_lifetime_days"]), "left": _int(row["days_left"]),
        "iss": _clip(_issuer(row["issuer"]), 80), "chain": _clip(row["chain"], 80),
        "srv": _clip(row["server"], 60), "via": _clip(row["via"], 80), "cname": _clip(row["cname"], 80),
        "rd": _clip(row["redirect"], 80), "th": row["tls13_how"], "ph": row["pq_how"], "hello": row["pq_hello"],
        "skip": len(row["ip_skipped"].split()),  # 只放个数，不放地址
    })
    keep_zero = ("s", "sc", "left")  # 这几项的 0 是有意义的，别当成空的丢掉
    return {k: v for k, v in e.items() if not (v in ("", None) or (v == 0 and k not in keep_zero))}


def _site(row: dict, cat_index: dict, plat_index: dict) -> dict:
    """一个网站在公开网页里的那条记录：公开的字段，加上它属于第几个类别、第几个平台。"""
    plat = row["cdn"] if row["cdn"] in plat_index else ("_other" if row["cdn"] else "_unknown")
    e = site_fields(row)
    return {"h": e.pop("h"), "c": cat_index[row["category"]], "p": plat_index[plat], **e}


def trend_point(date: str, rows: list[dict]) -> dict | None:
    done = [r for r in rows if r["score"] != ""]
    if not done:
        return None
    return {
        "d": date, "n": len(done), "pq": sum(r["pq_kex"] == "True" for r in done),
        "t13": sum(r["tls13"] == "True" for r in done), "avg": round(sum(int(r["score"]) for r in done) / len(done), 1),
    }


def changes(prev: list[dict], cur: list[dict], date: str) -> list[dict]:
    """两次扫描之间哪些网站变了。每条：d 日期、h 网站、f 变的是什么。

    f 的取值：added / removed（样本里加了、去了）、measured（b：这次测没测成）、
    pq / t13（b：这次支不支持；平台同时也换了的话，带上 pa、pb）、grade（a → b，只在前两项都没变时才记）。
    平台单独变了不记：没有别名时平台是靠响应头认的，同一个网站两次可能认成不同的平台。
    """
    old = {r["host"]: r for r in prev}
    seen, out = set(), []
    for r in cur:
        host = r["host"]
        seen.add(host)
        p = old.get(host)
        if p is None:
            out.append({"d": date, "h": host, "f": "added"})
            continue
        was, now = p["score"] != "", r["score"] != ""
        if was != now:
            out.append({"d": date, "h": host, "f": "measured", "b": now})
        if not (was and now):
            continue
        core = []
        for field, name in (("pq_kex", "pq"), ("tls13", "t13")):
            if p[field] != r[field]:
                core.append({"d": date, "h": host, "f": name, "b": r[field] == "True"})
        if core and p.has("cdn") and r.has("cdn") and p["cdn"] != r["cdn"]:
            for e in core:
                e["pa"], e["pb"] = p["cdn"], r["cdn"]
        out += core
        if not core and p["grade"] != r["grade"]:
            out.append({"d": date, "h": host, "f": "grade", "a": p["grade"], "b": r["grade"]})
    out += [{"d": date, "h": host, "f": "removed"} for host in old if host not in seen]
    return out


def build_data(rows: list[dict], date: str, previous: list[tuple[str, list[dict]]], automated: bool, generated: str, app: bool = False) -> dict:
    """网页里嵌的那份数据。rows 是这次扫描，previous 是以前的扫描 [(日期, 行)]，从早到晚。app：有没有“我的域名”那一页。"""
    data: dict = {"v": 1, "repo": REPO, "automated": automated, "generated": generated, "scan": None}
    if app:
        data["app"] = "app/"
    if not rows:
        return data

    done = [r for r in rows if r["score"] != ""]
    cats, plats = categories(rows), platforms(rows)
    cat_index = {c["id"]: i for i, c in enumerate(cats)}
    plat_index = {p["id"]: i for i, p in enumerate(plats)}
    times = sorted(r["scanned_at"] for r in rows if r["scanned_at"])
    states = [state(r) for r in rows]
    signed = [r["sig_alg"].lower() for r in done if r["sig_alg"]]

    data["scan"] = {
        "date": date, "total": len(rows), "n": len(done), "failed": len(rows) - len(done),
        "start": times[0][:16].replace("T", " ") if times else "", "end": times[-1][11:16] if times else "",
    }
    data["counts"] = {
        "pq": states.count(0), "t13only": states.count(1), "none": states.count(2),
        "avg": round(sum(int(r["score"]) for r in done) / len(done), 1) if done else 0,
        "grades": {g: sum(r["grade"] == g for r in done) for g in "ABCD"},
        "sig_known": len(signed), "pq_sig": sum(any(mark in s for mark in PQ_SIGNATURES) for s in signed),
    }
    data["categories"] = [{k: v for k, v in c.items() if k != "id"} for c in cats]
    data["platforms"] = plats
    data["sites"] = [_site(r, cat_index, plat_index) for r in rows]

    scans = [(d, r) for d, r in previous if r] + [(date, rows)]
    data["trend"] = [p for p in (trend_point(d, r) for d, r in scans) if p]
    data["prev"] = scans[-2][0] if len(scans) > 1 else None
    recent = scans[-(MAX_CHANGE_SCANS + 1):]
    data["events"] = [e for (_, a), (d, b) in zip(recent, recent[1:]) for e in changes(a, b, d)]
    return data


# ---------- 拼成一个 HTML 文件 ----------

def _embed(data: dict) -> str:
    """转成可以安全放进 <script> 标签里的 JSON：尖括号和 & 都转义，数据里写什么都跳不出这个标签。"""
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    for ch, esc in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), (" ", "\\u2028"), (" ", "\\u2029")):
        text = text.replace(ch, esc)
    return text


def _hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def render(data: dict) -> str:
    """把数据、样式、脚本填进模板。只有这一份样式和这一份脚本能在页面里生效（内容安全策略按它们的哈希放行）。"""
    html = (PAGE / "page.html").read_text(encoding="utf-8")
    css = (PAGE / "page.css").read_text(encoding="utf-8")
    detail = (PAGE / "detail.js").read_text(encoding="utf-8")  # 检测结果怎么显示：和“我的域名”那一页共用
    js = (PAGE / "page.js").read_text(encoding="utf-8")
    csp = (
        f"default-src 'none'; script-src {_hash(detail)} {_hash(js)}; style-src {_hash(css)}; img-src data:; "
        "base-uri 'none'; form-action 'none'"
    )
    for mark, text in (("__CSP__", csp), ("__CSS__", css), ("__DETAIL__", detail), ("__JS__", js)):
        html = html.replace(mark, text, 1)
    return html.replace("__DATA__", _embed(data), 1)  # 数据最后填：里面就算出现上面那些记号也不会被替换


# ---------- 监控服务那一页（登录、我的域名） ----------

class ConfigError(ValueError):
    """site.config.json 有问题。"""


def _key_kind(key: str) -> str:
    """这个 Supabase 密钥是哪一种：public（可以放进网页）、secret（绝对不能）、unknown。"""
    if key.startswith("sb_secret_"):
        return "secret"
    if re.fullmatch(r"sb_publishable_[A-Za-z0-9_-]{10,}", key):
        return "public"
    parts = key.split(".")
    if len(parts) == 3:  # 旧式密钥是一个 JWT，中间那段写着它的角色
        try:
            role = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))).get("role")
        except (ValueError, AttributeError):
            return "unknown"
        return {"anon": "public", "service_role": "secret"}.get(role, "unknown")
    return "unknown"


def check_supabase(url, key) -> tuple[str, str]:
    """核对 Supabase 的项目地址和密钥，返回整理好的 (地址, 密钥)。

    地址格式不对、密钥认不出来、或者给的是服务端密钥，都报 ConfigError。网页和检测服务都只用公开的那种密钥。
    """
    url = str(url or "").strip().rstrip("/")
    key = str(key or "").strip()
    if not re.fullmatch(r"https://[a-z0-9]{8,40}\.supabase\.co", url):
        raise ConfigError("supabase_url 应该长这样：https://abcdefghijklmnop.supabase.co")
    kind = _key_kind(key)
    if kind == "secret":
        raise ConfigError(
            "supabase_key 里放的是服务端密钥（secret key 或 service_role）。它能绕过所有权限检查，"
            "绝对不能放进网页，也不能提交到仓库。换成 publishable key，并到 Supabase 后台把这个密钥作废。"
        )
    if kind != "public":
        raise ConfigError("认不出 supabase_key：应该是 sb_publishable_ 开头的 publishable key。")
    return url, key


def read_config(path: str) -> dict:
    """读监控服务的配置，返回 {"url", "key"}；填了检测服务的地址（api_url）就再带上 "api"。有问题报 ConfigError。"""
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError(f"{path} 读不了：{e}") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} 里应该是一个 JSON 对象。")
    url, key = check_supabase(raw.get("supabase_url"), raw.get("supabase_key"))
    config = {"url": url, "key": key}
    api = str(raw.get("api_url") or "").strip().rstrip("/")
    if api:
        label = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
        if len(api) > 261 or not re.fullmatch(rf"https://{label}(\.{label})+", api):
            raise ConfigError("api_url 应该长这样：https://pq-ready.example.azurecontainerapps.io（https 开头，后面只有主机名，不带路径和端口）")
        config["api"] = api
    return config


def render_app(config: dict) -> str:
    """“我的域名”那一页。和公开网页一样是一个文件，只放行自带的脚本和样式；
    另外只允许它连这一个 Supabase 项目，配置里填了检测服务的话再加上检测服务。"""
    html = (PAGE / "app.html").read_text(encoding="utf-8")
    css = (PAGE / "page.css").read_text(encoding="utf-8") + (PAGE / "app.css").read_text(encoding="utf-8")
    vendor = VENDOR.read_text(encoding="utf-8")
    detail = (PAGE / "detail.js").read_text(encoding="utf-8")
    js = (PAGE / "app.js").read_text(encoding="utf-8")
    if hashlib.sha256(vendor.encode("utf-8")).hexdigest() != VENDOR_SHA256:
        raise ConfigError(f"{VENDOR.name} 和登记的校验值对不上：文件被改过，或者没下载完整。")
    api = config.get("api")
    connect = config["url"] + (f" {api}" if api else "")
    csp = (
        f"default-src 'none'; script-src {_hash(vendor)} {_hash(detail)} {_hash(js)}; style-src {_hash(css)}; img-src data:; "
        f"connect-src {connect}; base-uri 'none'; form-action 'none'"
    )
    for mark, text in (("__CSP__", csp), ("__CSS__", css), ("__VENDOR__", vendor), ("__DETAIL__", detail), ("__JS__", js)):
        html = html.replace(mark, text, 1)
    data = {"url": config["url"], "key": config["key"], "repo": REPO}
    if api:
        data["api"] = api  # 没填检测服务的地址，页面上就不出现“检测一个网站”
    return html.replace("__DATA__", _embed(data), 1)


def build(results: str | None, outdir: str, history: str | None = None, automated: bool | None = None,
          now: datetime | None = None, config: str | None = None) -> int:
    """生成 outdir/index.html；给了 config 就再生成 outdir/app/index.html。results 不给就用历史目录里最新的一份。返回退出码。"""
    app_page = None
    if config:
        try:
            app_page = render_app(read_config(config))
        except ConfigError as e:
            print(f"配置有问题，网页没有生成。{e}")
            return 1
    scans = history_files(history)
    if results:
        rows = read_rows(results)
        date = max((r["scanned_at"][:10] for r in rows if r["scanned_at"]), default="") or (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
        earlier = [(d, p) for d, p in scans if d < date]
    elif scans:
        (date, latest), earlier = scans[-1], scans[:-1]
        rows = read_rows(latest)
    elif history:
        rows, date, earlier = [], "", []
        print(f"{history} 里还没有扫描结果，生成的是一张占位页面。")
    else:
        print("要给一个结果文件，或者用 --history 指定历史目录。")
        return 2

    if automated is None:
        automated = os.environ.get("GITHUB_ACTIONS") == "true"
    generated = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M")
    data = build_data(rows, date, [(d, read_rows(p)) for d, p in earlier], automated, generated, app=bool(app_page))

    pages = [("index.html", render(data))] + ([(os.path.join("app", "index.html"), app_page)] if app_page else [])
    for name, html in pages:
        path = os.path.join(outdir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(html)
        print(f"网页写好了：{path}")
    return 0
