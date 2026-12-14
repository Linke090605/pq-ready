"""报告：读 scan 输出的 CSV，画图并写一份 Markdown 报告（中文或英文）。

输出到 outdir：report.md 和几张图（等级分布、各项支持率、分类对比、CDN 和托管平台、证书有效期，
给了历史目录还有趋势图）。英文版的文件名多一个 .en：report.en.md、grades.en.png……
"""

from __future__ import annotations

import os
import re
from datetime import date

import matplotlib

matplotlib.use("Agg")  # 只存图片，不弹窗口

import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from matplotlib.patches import FancyBboxPatch, Rectangle  # noqa: E402

from . import score  # noqa: E402

GRADES = [("A", "≥ 85"), ("B", "65–84"), ("C", "40–64"), ("D", "< 40")]
CHECK_COLUMNS = ["tls13", "pq_kex", "short_cert", "strong_key"]
LIFETIMES = [("≤ 47", 0, 47), ("48–100", 48, 100), ("101–200", 101, 200), ("201–398", 201, 398), ("> 398", 399, 10**6)]
CHARTS = ["grades", "support", "categories", "platforms", "lifetimes", "trend"]
MIN_PLATFORM_SITES = 3  # 网站数不到这个数的平台，图表里并成“其他平台”

# ---------- 两种语言的文字 ----------

TEXT = {
    "zh": {
        "title": "# PQ-Ready 扫描报告",
        "time": "扫描时间：{start} 到 {end}（UTC）",
        "totals": "共扫描 {total} 个网站，{n} 个测出了结果，{failed} 个没测成。",
        "summary": "摘要",
        "s_pq": "- **后量子密钥交换**：{k} / {n}（{share}）能用后量子混合组完成握手。",
        "s_tls13": "- **TLS 1.3**：{k} / {n}（{share}）支持。",
        "s_grades": "- **等级**：{grades}；平均 {avg:.0f} 分。",
        "grade_count": "{g} {k} 个",
        "s_cats": "- **分类**：后量子密钥交换支持率最高的是{best}（{bk} / {bn}），最低的是{worst}（{wk} / {wn}）。",
        "s_platforms": "- **CDN 和托管平台**：{k} / {n} 个网站认出了平台。网站最多的几家，后量子支持数是 {parts}。",
        "s_platforms_all": "这几家上开了 TLS 1.3 的网站全部支持后量子。",
        "s_default": "- **默认握手**：不特意只给后量子组、像浏览器那样握手时，{k} / {n}（{share}）协商出的就是后量子混合组。",
        "s_stalled": "- **不兼容**：{k} 个网站对带后量子密钥的 ClientHello 不回应，只带传统组的才有回应：{names}。",
        "s_certs": "- **证书**：{total} 张证书的公钥，{parts}{tail}",
        "cert_count": "{name} {k} 张",
        "cert_tail_classic": "，没有后量子签名算法。支持后量子密钥交换，不等于证书签名已经是后量子的。",
        "key_names": {"RSA": "RSA", "EC": "椭圆曲线"},
        "sep": "，", "list_sep": "、", "and_more": " 等 {k} 个", "period": "。", "colon": "：",
        "count_share": "{k} / {n}（{share}）",
        "grades": "等级分布", "g_sub": "{n} 个测出结果的网站，按总分分成四档", "points": "{span} 分",
        "h_grade": ["等级", "分数", "网站数"],
        "support": "各项支持率", "support_title": "各项检测的支持率", "support_sub": "{n} 个测出结果的网站里，每一项有多少比例支持",
        "checks": {
            "tls13": ("TLS 1.3", "TLS 1.3"),
            "pq_kex": ("后量子密钥交换", "后量子密钥交换（混合组）"),
            "short_cert": ("证书有效期 ≤ 100 天", "证书有效期 ≤ 100 天"),
            "strong_key": ("证书密钥达标", "证书密钥达标（EC ≥ 256 位或 RSA ≥ 3072 位）"),
        },
        "h_support": ["检测项", "支持的网站", "比例"],
        "categories": "分类对比", "cat_title": "各类网站对比", "cat_sub": "每一类里支持的网站比例，按后量子密钥交换从高到低排",
        "h_cats": ["分类", "网站数", "平均分", "TLS 1.3", "后量子密钥交换"],
        "uncategorized": "未分类", "category_names": {},
        "platforms": "CDN 和托管平台", "plat_title": "按 CDN 和托管平台看",
        "plat_sub": "每个平台上支持的网站比例，按网站数从多到少排；括号里是网站数",
        "plat_intro": "网站放在 CDN 后面时，和访问者握手的是 CDN。平台是按 DNS 最终指向的名字和响应头认的，认不出来的多半是自己搭的服务器。",
        "h_plat": ["平台", "网站数", "TLS 1.3", "后量子密钥交换"],
        "other_platforms": "其他平台", "unknown_platform": "没认出来",
        "handshake": "握手细节",
        "hs_groups": "像浏览器那样握手（ClientHello 里同时带后量子和传统两种密钥）时，服务器选了哪个密钥交换组：",
        "h_groups": ["密钥交换组", "种类", "网站数"],
        "hybrid": "后量子混合", "classical": "传统", "no_tls13": "（不支持 TLS 1.3）",
        "hs_not_default": "有 {k} 个网站支持后量子混合组，但默认握手时选的是传统组：{names}。",
        "hs_sigs": "握手时服务器用来签名、证明身份的算法：",
        "h_sigs": ["握手签名算法", "网站数"],
        "hs_sigs_classic": "全部是传统算法（RSA 或椭圆曲线），没有一个用后量子签名。密钥交换已经在迁移，签名还没有开始。",
        "hs_stalled": "对带后量子密钥的 ClientHello 不回应、只带传统组的才有回应的网站（{k} 个）：{names}。新版浏览器默认就会带后量子密钥。",
        "hs_skipped": "有地址握手没回应的网站（{k} 个）：{names}。一个域名常有好几个地址，这些网站排在前面的地址连得上，但 TLS 握手没等到回应；这里测的是后面握得上手的那个地址。",
        "certs": "证书", "life_title": "证书有效期", "life_sub": "{n} 张证书按总有效期分组（天）",
        "life_intro": "行业规则正在分步缩短证书有效期的上限：200 天、100 天、47 天。有效期越短，换成后量子证书时越容易。",
        "h_life": ["有效期（天）", "证书数"], "h_keys": ["证书公钥", "证书数"],
        "trend": "趋势", "trend_title": "支持率随时间的变化", "trend_sub": "每次扫描里支持的网站比例",
        "trend_one": "历史目录里只有一次扫描，还画不出趋势。",
        "h_trend": ["扫描日期", "测出结果的网站", "TLS 1.3", "后量子密钥交换", "平均分"],
        "cases": "典型案例", "highest": "- **最高分 {s}**：{names}", "lowest": "- **最低分 {s}**：{names}",
        "review": "- **需要复查（{k} 个）**：有步骤没测成，那一项按不支持算。",
        "not_measured": "- **没测成（{k} 个）**：",
        "all": "全部结果",
        "h_all": ["网站", "分类", "分数", "等级", "TLS 1.3", "后量子密钥交换", "证书密钥", "证书有效期", "平台"],
        "days": "{d} 天",
        "notes": "说明",
        "note_lines": [
            "- 清单里的主机名如果在 X 和 www.X 之间跳转（比如根域名跳到 www），测的是跳转后的那个；跳去别的主机名不跟。",
            "- 网站放在 CDN 后面时，测到的是 CDN 节点的配置，不一定是网站自己的服务器。",
            "- 结果只代表扫描那一刻、从扫描所在的网络看到的情况。很多网站会按访问者的位置分配不同的节点，换个地方测可能不一样。",
            "- “后量子密钥交换”指能用后量子混合组（X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024 之一）完成 TLS 1.3 握手，防的是“先存后解”。它不代表证书和握手签名也是后量子的，那要看“证书密钥”一栏。",
            "- 评分：后量子密钥交换 50 分，TLS 1.3 20 分，证书有效期最多 20 分，证书密钥最多 10 分。A ≥ 85，B 65–84，C 40–64，D < 40。",
        ],
        "done": "报告写好了：{path}", "no_font": "提示：没找到中文字体，图里的中文会显示成方框",
        "errors": {},
    },
    "en": {
        "title": "# PQ-Ready scan report",
        "time": "Scan time: {start} to {end} (UTC)",
        "totals": "{total} sites scanned: {n} measured, {failed} not measured.",
        "summary": "Summary",
        "s_pq": "- **Post-quantum key exchange**: {k} / {n} ({share}) complete a handshake with a post-quantum hybrid group.",
        "s_tls13": "- **TLS 1.3**: {k} / {n} ({share}) support it.",
        "s_grades": "- **Grades**: {grades}; average score {avg:.0f}.",
        "grade_count": "{k} {g}",
        "s_cats": "- **Categories**: post-quantum key exchange is most common in {best} ({bk} / {bn}) and least common in {worst} ({wk} / {wn}).",
        "s_platforms": "- **CDNs and hosting platforms**: the platform was recognized for {k} / {n} sites. On the largest ones, the sites with post-quantum key exchange are {parts}.",
        "s_platforms_all": " On these platforms every site that has TLS 1.3 also has post-quantum key exchange.",
        "s_default": "- **Default handshake**: when the client does not insist on post-quantum groups and connects like a browser, {k} / {n} ({share}) negotiate a post-quantum hybrid group.",
        "s_stalled": "- **Incompatible**: sites that do not answer a ClientHello carrying a post-quantum key and only answer one with classical groups ({k}): {names}.",
        "s_certs": "- **Certificates**: of {total} certificate public keys, {parts}{tail}",
        "cert_count": "{k} are {name}",
        "cert_tail_classic": ". None uses a post-quantum signature algorithm. Post-quantum key exchange does not make the certificate post-quantum.",
        "key_names": {"RSA": "RSA", "EC": "elliptic curve"},
        "sep": ", ", "list_sep": ", ", "and_more": " and others ({k} in total)", "period": ".", "colon": ": ",
        "count_share": "{k} / {n} ({share})",
        "grades": "Grades", "g_sub": "{n} measured sites in four grades by total score", "points": "{span}",
        "h_grade": ["Grade", "Score", "Sites"],
        "support": "Support by check", "support_title": "Support by check", "support_sub": "Share of the {n} measured sites that pass each check",
        "checks": {
            "tls13": ("TLS 1.3", "TLS 1.3"),
            "pq_kex": ("Post-quantum key exchange", "Post-quantum key exchange (hybrid group)"),
            "short_cert": ("Certificate lifetime ≤ 100 days", "Certificate lifetime ≤ 100 days"),
            "strong_key": ("Strong certificate key", "Strong certificate key (EC ≥ 256 bits or RSA ≥ 3072 bits)"),
        },
        "h_support": ["Check", "Sites", "Share"],
        "categories": "By category", "cat_title": "By category", "cat_sub": "Share of sites in each category, sorted by post-quantum key exchange",
        "h_cats": ["Category", "Sites", "Average score", "TLS 1.3", "Post-quantum key exchange"],
        "uncategorized": "Uncategorized",
        "category_names": {
            "全球热门": "Global top sites", "科技": "Tech", "金融": "Finance", "大学": "Universities",
            "美国政府": "US government", "中国网站": "Chinese sites",
        },
        "platforms": "CDNs and hosting platforms", "plat_title": "By CDN and hosting platform",
        "plat_sub": "Share of sites on each platform, sorted by number of sites (in brackets)",
        "plat_intro": "When a site sits behind a CDN, the CDN is the party that does the handshake. Platforms are recognized from the name DNS finally points to and from response headers. Unrecognized sites mostly run their own servers.",
        "h_plat": ["Platform", "Sites", "TLS 1.3", "Post-quantum key exchange"],
        "other_platforms": "Other platforms", "unknown_platform": "Not recognized",
        "handshake": "Handshake details",
        "hs_groups": "The key-exchange group the server picks when the client connects like a browser (the ClientHello carries both a post-quantum and a classical key):",
        "h_groups": ["Key-exchange group", "Kind", "Sites"],
        "hybrid": "post-quantum hybrid", "classical": "classical", "no_tls13": "(no TLS 1.3)",
        "hs_not_default": "Sites that support a post-quantum hybrid group but pick a classical group in a default handshake ({k}): {names}.",
        "hs_sigs": "The algorithm the server signs the handshake with to prove its identity:",
        "h_sigs": ["Handshake signature algorithm", "Sites"],
        "hs_sigs_classic": "All of them are classical (RSA or elliptic curve). No site uses a post-quantum signature. Key exchange is migrating; signatures have not started.",
        "hs_stalled": "Sites that do not answer a ClientHello carrying a post-quantum key and only answer one with classical groups ({k}): {names}. Current browsers send a post-quantum key by default.",
        "hs_skipped": "Sites with an address that did not answer the handshake ({k}): {names}. A domain often has several addresses. For these sites an earlier address accepted the connection but did not answer the TLS handshake in time, so the address that did answer was measured.",
        "certs": "Certificates", "life_title": "Certificate lifetime", "life_sub": "{n} certificates grouped by total lifetime (days)",
        "life_intro": "Industry rules are lowering the maximum certificate lifetime in steps: 200 days, 100 days, 47 days. A shorter lifetime makes the later switch to post-quantum certificates easier.",
        "h_life": ["Lifetime (days)", "Certificates"], "h_keys": ["Certificate public key", "Certificates"],
        "trend": "Trend", "trend_title": "Support over time", "trend_sub": "Share of sites in each scan",
        "trend_one": "The history folder holds only one scan, so there is no trend to draw yet.",
        "h_trend": ["Scan date", "Sites measured", "TLS 1.3", "Post-quantum key exchange", "Average score"],
        "cases": "Notable sites", "highest": "- **Highest score {s}**: {names}", "lowest": "- **Lowest score {s}**: {names}",
        "review": "- **Needs review ({k})**: a step could not be measured, and that check counts as unsupported.",
        "not_measured": "- **Not measured ({k})**:",
        "all": "All results",
        "h_all": ["Site", "Category", "Score", "Grade", "TLS 1.3", "Post-quantum key exchange", "Certificate key", "Certificate lifetime", "Platform"],
        "days": "{d} days",
        "notes": "Notes",
        "note_lines": [
            "- When a listed hostname redirects between X and www.X (a root domain to its www host), the host it lands on is measured. Redirects to any other hostname are not followed.",
            "- For a site behind a CDN, the result describes the CDN edge, not necessarily the site's own servers.",
            "- A result describes one moment, seen from the network the scan ran on. Many sites send visitors to different servers by location, so a scan from elsewhere can differ.",
            "- \"Post-quantum key exchange\" means a TLS 1.3 handshake completes with a post-quantum hybrid group (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024). It protects against \"harvest now, decrypt later\". It says nothing about the certificate or the handshake signature; see the certificate key column for that.",
            "- Scoring: post-quantum key exchange 50 points, TLS 1.3 20, certificate lifetime up to 20, certificate key up to 10. A ≥ 85, B 65–84, C 40–64, D < 40.",
        ],
        "done": "Report written: {path}", "no_font": "",
        "errors": {  # 结果文件里的 error 是中文写的，英文报告里换成英文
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
        },
    },
}

# ---------- 画图用的常量：颜色、尺寸都以像素计，存图时放大 2 倍 ----------
W = 720
INK, INK2 = "#191919", "#666666"  # 主要文字、次要文字
AXIS, GRID = "#c2c2c2", "#e6e6e6"
BLUE, TRACK = "#257de0", "#cce3fd"  # 条和它的底槽（同一个蓝，浅一档）
GRADE_BLUES = {"A": "#0f4a96", "B": "#2370cd", "C": "#519ced", "D": "#84b9f3"}  # 同一个蓝，A 最深
LINE_PQ, LINE_TLS13 = BLUE, "#f47230"  # 趋势图的两条线：蓝和橙（色盲也分得开），线尾直接标名字，下面还有表
CJK_FONTS = [
    "PingFang SC", "Hiragino Sans GB", "PingFang HK", "Heiti SC", "Heiti TC", "STHeiti",
    "Arial Unicode MS", "Songti SC", "Microsoft YaHei", "SimHei", "Noto Sans CJK SC",
    "Noto Sans SC", "Source Han Sans SC", "Noto Sans CJK JP", "WenQuanYi Micro Hei",
]
LATIN_FONTS = ["Helvetica Neue", "Helvetica", "Arial", "Liberation Sans", "DejaVu Sans"]


# ---------- 读数据 ----------

def _key_points(key_type: str, bits: float) -> int:
    """证书密钥这一项得几分（直接用 score.py 的规则，免得两边不一致）。"""
    if not key_type or bits != bits:  # bits != bits：是 NaN
        return 0
    return score.score(score.SiteResult(False, False, None, key_type, int(bits)))


def load(results_csv: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """读结果，返回 (测出结果的行, 没测成的行)。"""
    df = pd.read_csv(results_csv, dtype=str, keep_default_na=False)
    for col in ("category", "scanned_at", "scanned_host", "cdn", "default_group", "sig_alg", "pq_hello", "ip_skipped"):
        if col not in df:  # 早期的结果文件没有这几列
            df[col] = ""
    done = df[df["score"] != ""].copy()
    done["score"] = done["score"].astype(int)
    done["tls13"] = done["tls13"] == "True"
    done["pq_kex"] = done["pq_kex"] == "True"
    done["lifetime"] = pd.to_numeric(done["cert_lifetime_days"], errors="coerce")
    done["short_cert"] = done["lifetime"] <= 100
    bits = pd.to_numeric(done["key_bits"], errors="coerce")
    done["strong_key"] = [_key_points(t, b) == 10 for t, b in zip(done["key_type"], bits)]
    done["hybrid_default"] = pd.Series(["MLKEM" in g.upper() for g in done["default_group"]], index=done.index, dtype=bool)
    return done, df[df["score"] == ""]


def by_category(done: pd.DataFrame, uncategorized: str = "未分类") -> list[dict]:
    """每个分类一行：网站数、平均分、两项支持数。没写分类就返回空列表。"""
    if not (done["category"] != "").any():
        return []
    rows = []
    for name, group in done.groupby(done["category"].replace("", uncategorized), sort=False):
        rows.append({
            "name": name, "n": len(group), "avg": group["score"].mean(),
            "tls13": int(group["tls13"].sum()), "pq_kex": int(group["pq_kex"].sum()),
        })
    return rows


def by_platform(done: pd.DataFrame, other: str = "其他平台", unknown: str = "没认出来") -> list[dict]:
    """每个 CDN 或托管平台一行，按网站数从多到少。网站少的并成“其他平台”，没认出来的放最后。

    一个平台都没认出来（或者是没有 cdn 这一列的旧结果）就返回空列表。
    """
    if not (done["cdn"] != "").any():
        return []

    def row(name, group, known=True):
        return {"name": name, "n": len(group), "tls13": int(group["tls13"].sum()), "pq_kex": int(group["pq_kex"].sum()), "known": known}

    rows, small = [], []
    for name, group in done[done["cdn"] != ""].groupby("cdn"):
        (rows if len(group) >= MIN_PLATFORM_SITES else small).append(row(name, group))
    rows.sort(key=lambda r: (-r["n"], r["name"]))
    if small:
        rest = done[done["cdn"].isin([r["name"] for r in small])]
        rows.append(row(other, rest))
    if (done["cdn"] == "").any():
        rows.append(row(unknown, done[done["cdn"] == ""], known=False))
    return rows


def load_history(folder: str) -> list[dict]:
    """读历史目录里按日期命名的结果文件（2026-12-11.csv），每个文件一行汇总，按日期排好。"""
    points = []
    for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        m = re.fullmatch(r"(\d{4}-\d\d-\d\d)\.csv", name)
        if not m:
            continue
        done, _ = load(os.path.join(folder, name))
        if len(done):
            points.append({
                "date": m[1], "n": len(done), "tls13": int(done["tls13"].sum()),
                "pq_kex": int(done["pq_kex"].sum()), "avg": done["score"].mean(),
            })
    return points


# ---------- 画图 ----------

def _use_fonts(lang: str, warn: str) -> None:
    installed = {f.name for f in font_manager.fontManager.ttflist}
    cjk = next((name for name in CJK_FONTS if name in installed), None)
    latin = next((name for name in LATIN_FONTS if name in installed), "DejaVu Sans")
    if lang == "zh":
        if cjk is None and warn:
            print(warn)
        plt.rcParams["font.family"] = [cjk] if cjk else [latin]
    else:  # 英文版：西文字体在前，中文字体垫底（分类名没有英文说法时还能显示）
        plt.rcParams["font.family"] = [latin, cjk] if cjk else [latin]


def _canvas(height: int):
    """一张 W×height 像素的白底画布，坐标和网页一样：左上角是 (0, 0)，y 向下。"""
    fig = plt.figure(figsize=(W / 100, height / 100), dpi=100, facecolor="white")
    ax = fig.add_axes((0, 0, 1, 1))
    ax.set_xlim(0, W)
    ax.set_ylim(height, 0)
    ax.axis("off")
    return fig, ax


def _text(ax, x, y, s, size=13, color=INK, ha="left", va="center"):
    ax.text(x, y, s, fontsize=size * 0.72, color=color, ha=ha, va=va)  # 1 像素 = 0.72 磅


def _bar(ax, x, y, w, h, color, tip="right"):
    """一根条：数据那一端 4 像素圆角，基线那一端直角。tip="right" 是横条，"top" 是竖条。"""
    if w <= 0 or h <= 0:
        return
    r = min(4, w / 2, h / 2)
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}", linewidth=0, facecolor=color))
    if tip == "right":
        ax.add_patch(Rectangle((x, y), r, h, linewidth=0, facecolor=color))  # 把左端补成直角
    else:
        ax.add_patch(Rectangle((x, y + h - r), w, r, linewidth=0, facecolor=color))  # 把底端补成直角


def _meter(ax, x, y, w, share, thick=14):
    """一条比例尺：浅色底槽是 100%，深色部分是 share。"""
    _bar(ax, x, y - thick / 2, w, thick, TRACK)
    _bar(ax, x, y - thick / 2, w * share, thick, BLUE)


def _save(fig, path: str) -> None:
    fig.savefig(path, dpi=200)
    plt.close(fig)


def _width(s: str, size: float = 13) -> float:
    """粗略估计一段文字有多宽：中文一个字算一个字号宽，英文数字算 0.58 个。"""
    return sum(size if ord(ch) > 0x2E7F else size * 0.58 for ch in s)


def _columns(ax, items: list[tuple[str, str, int]], colors: list[str], base: int = 240, top: int = 100) -> None:
    """一排竖条：items 是 [(主标签, 副标签, 数量)]，条顶标数量。"""
    biggest = max(max(n for _, _, n in items), 1)
    step = 480 / len(items)
    for i, (label, sub, n) in enumerate(items):
        cx = 120 + step * (i + 0.5)
        height = (base - top) * n / biggest
        _bar(ax, cx - 12, base - height, 24, height, colors[i], tip="top")
        _text(ax, cx, base - height - 14, str(n), size=14, ha="center")
        _text(ax, cx, base + 22, label, size=15 if sub else 13, ha="center")
        if sub:
            _text(ax, cx, base + 42, sub, size=11, color=INK2, ha="center")
    ax.plot([120, 600], [base, base], color=AXIS, linewidth=0.72)


def chart_grades(done: pd.DataFrame, path: str, t: dict) -> None:
    counts = done["grade"].value_counts()
    fig, ax = _canvas(310)
    _text(ax, 24, 30, t["grades"], size=15)
    _text(ax, 24, 52, t["g_sub"].format(n=len(done)), size=12, color=INK2)
    items = [(g, t["points"].format(span=span), int(counts.get(g, 0))) for g, span in GRADES]
    _columns(ax, items, [GRADE_BLUES[g] for g, _ in GRADES])
    _save(fig, path)


def chart_lifetimes(counts: list[int], path: str, t: dict) -> None:
    fig, ax = _canvas(290)
    _text(ax, 24, 30, t["life_title"], size=15)
    _text(ax, 24, 52, t["life_sub"].format(n=sum(counts)), size=12, color=INK2)
    _columns(ax, [(label, "", n) for (label, _, _), n in zip(LIFETIMES, counts)], [BLUE] * len(counts))
    _save(fig, path)


def chart_support(done: pd.DataFrame, path: str, t: dict) -> None:
    n = len(done)
    labels = [t["checks"][col][0] for col in CHECK_COLUMNS]
    left = max(190, 24 + max(_width(s) for s in labels) + 16)
    fig, ax = _canvas(84 + 40 * len(CHECK_COLUMNS) + 8)
    _text(ax, 24, 30, t["support_title"], size=15)
    _text(ax, 24, 52, t["support_sub"].format(n=n), size=12, color=INK2)
    for i, (col, label) in enumerate(zip(CHECK_COLUMNS, labels)):
        y = 96 + 40 * i
        share = done[col].sum() / n
        _text(ax, 24, y, label)
        _meter(ax, left, y, W - left - 80, share)
        _text(ax, W - 24, y, f"{round(100 * share)}%", ha="right")
    _save(fig, path)


def chart_shares(rows: list[dict], path: str, title: str, subtitle: str, t: dict, counts: bool = False) -> None:
    """每行一个分组，两栏比例尺：后量子密钥交换、TLS 1.3。counts=True 时名字后面带上网站数。"""
    names = [f"{r['name']} ({r['n']})" if counts else r["name"] for r in rows]
    gutter = min(250, max(96, 24 + max(_width(s) for s in names) + 12))  # 左边留给名字
    panel = (W - 24 - gutter - 24 - 32) / 2  # 两栏，各放一项；栏间距 32
    fig, ax = _canvas(108 + 36 * len(rows) + 8)
    _text(ax, 24, 30, title, size=15)
    _text(ax, 24, 52, subtitle, size=12, color=INK2)
    for k, col in enumerate(["pq_kex", "tls13"]):
        x = gutter + k * (panel + 32)
        _text(ax, x, 88, t["checks"][col][0], size=12, color=INK2)
        for i, r in enumerate(rows):
            y = 118 + 36 * i
            share = r[col] / r["n"]
            _meter(ax, x, y, panel - 52, share)
            _text(ax, x + panel - 44, y, f"{round(100 * share)}%")
    for i, name in enumerate(names):
        _text(ax, 24, 118 + 36 * i, name)
    _save(fig, path)


def chart_trend(points: list[dict], path: str, t: dict) -> None:
    """两条线：后量子密钥交换和 TLS 1.3 的支持率。纵轴固定 0–100%，线尾直接标名字和最新的数。"""
    fig, ax = _canvas(330)
    _text(ax, 24, 30, t["trend_title"], size=15)
    _text(ax, 24, 52, t["trend_sub"], size=12, color=INK2)
    left, right, top, base = 64, W - 230, 84, 270
    for pct in (0, 25, 50, 75, 100):
        y = base - (base - top) * pct / 100
        ax.plot([left, right], [y, y], color=AXIS if pct == 0 else GRID, linewidth=0.72)
        _text(ax, left - 10, y, f"{pct}%", size=11, color=INK2, ha="right")
    days = [(date.fromisoformat(p["date"]) - date.fromisoformat(points[0]["date"])).days for p in points]
    xs = [left + (right - left) * d / max(days[-1], 1) for d in days]  # 横轴按真实的日期间隔排
    ends = []
    for col, color in (("tls13", LINE_TLS13), ("pq_kex", LINE_PQ)):
        ys = [base - (base - top) * p[col] / p["n"] for p in points]
        ax.plot(xs, ys, color=color, linewidth=2 * 0.72, solid_capstyle="round", zorder=3)
        ax.scatter(xs, ys, s=(8 * 0.72) ** 2, color=color, edgecolors="white", linewidths=2 * 0.72, zorder=4)
        ends.append([ys[-1], f"{t['checks'][col][0]}  {round(100 * points[-1][col] / points[-1]['n'])}%"])
    if abs(ends[0][0] - ends[1][0]) < 18:  # 两条线的终点挨得太近：把两个标签上下错开
        upper, lower = sorted(ends, key=lambda e: e[0])
        middle = (upper[0] + lower[0]) / 2
        upper[0], lower[0] = middle - 9, middle + 9
    for y, label in ends:
        _text(ax, right + 14, y, label, size=12)
    # 日期标在数据点下面：最后一个一定标，其余的从左往右、和已经标的隔开 50 像素以上才标
    labeled = [xs[-1]]
    _text(ax, xs[-1], base + 20, points[-1]["date"][5:], size=11, color=INK2, ha="center")
    for x, p in zip(xs[:-1], points[:-1]):
        if all(abs(x - other) >= 50 for other in labeled):
            labeled.append(x)
            _text(ax, x, base + 20, p["date"][5:], size=11, color=INK2, ha="center")
    first, final = points[0]["date"][:4], points[-1]["date"][:4]
    _text(ax, left, base + 44, first if first == final else f"{first}–{final}", size=11, color=INK2, ha="center")
    _save(fig, path)


# ---------- 写 Markdown ----------

def _table(header: list[str], rows: list[list]) -> list[str]:
    def line(cells):
        return "| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |"

    return [line(header), line(["---"] * len(header)), *(line(r) for r in rows), ""]


def _share(k: int, n: int) -> str:
    return f"{round(100 * k / n)}%"


def _names(hosts, t: dict, limit: int = 6) -> str:
    hosts = list(hosts)
    more = t["and_more"].format(k=len(hosts)) if len(hosts) > limit else ""
    return t["list_sep"].join(hosts[:limit]) + more


def _clip(s: str, limit: int = 160) -> str:
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _error(s: str, t: dict) -> str:
    for zh, other in t["errors"].items():
        s = s.replace(zh, other)
    return _clip(s)


def _is_hybrid(group: str) -> bool:
    return "MLKEM" in group.upper()


def _is_pq_signature(alg: str) -> bool:
    return any(mark in alg.lower() for mark in ("mldsa", "ml-dsa", "slhdsa", "slh-dsa", "falcon", "dilithium", "sphincs"))


def make_report(results_csv: str, outdir: str, lang: str = "zh", history: str | None = None) -> None:
    """生成报告：outdir/report.md 和几张图。lang="en" 出英文版（文件名多一个 .en）。"""
    t = TEXT[lang]
    ext = "" if lang == "zh" else f".{lang}"
    done, failed = load(results_csv)
    os.makedirs(outdir, exist_ok=True)
    for name in CHARTS:  # 先清掉上一次的图，免得和这次的结果对不上
        old = os.path.join(outdir, f"{name}{ext}.png")
        if os.path.exists(old):
            os.remove(old)

    def png(name: str) -> str:
        return os.path.join(outdir, f"{name}{ext}.png")

    def figure(name: str, alt: str) -> list[str]:
        return [f"![{alt}]({name}{ext}.png)", ""]

    def category_name(name: str) -> str:
        return t["category_names"].get(name, name)

    n, total = len(done), len(done) + len(failed)
    md = [t["title"], ""]

    times = sorted(x for x in pd.concat([done["scanned_at"], failed["scanned_at"]]) if x)
    if times:
        md += [t["time"].format(start=times[0][:16].replace("T", " "), end=times[-1][11:16]), ""]
    md += [t["totals"].format(total=total, n=n, failed=len(failed)), ""]

    if n:
        _use_fonts(lang, t["no_font"])
        cats = by_category(done, t["uncategorized"])
        for c in cats:
            c["name"] = category_name(c["name"])
        plats = by_platform(done, t["other_platforms"], t["unknown_platform"])
        counts = done["grade"].value_counts()
        pq, tls13 = int(done["pq_kex"].sum()), int(done["tls13"].sum())
        with_tls13 = done[done["tls13"] & (done["default_group"] != "")]
        hybrid_default = int(with_tls13["hybrid_default"].sum())
        stalled = done[done["pq_hello"] == "stalled"]
        skipped = done[done["ip_skipped"] != ""]

        # 摘要
        md += [f"## {t['summary']}", ""]
        md.append(t["s_pq"].format(k=pq, n=n, share=_share(pq, n)))
        md.append(t["s_tls13"].format(k=tls13, n=n, share=_share(tls13, n)))
        grades = t["sep"].join(t["grade_count"].format(g=g, k=int(counts.get(g, 0))) for g, _ in GRADES)
        md.append(t["s_grades"].format(grades=grades, avg=done["score"].mean()))
        if len(cats) > 1:
            ranked = sorted(cats, key=lambda c: (c["pq_kex"] / c["n"], c["avg"]), reverse=True)
            best, worst = ranked[0], ranked[-1]
            md.append(t["s_cats"].format(best=best["name"], bk=best["pq_kex"], bn=best["n"], worst=worst["name"], wk=worst["pq_kex"], wn=worst["n"]))
        if plats:
            big = [r for r in plats if r["known"] and r["name"] != t["other_platforms"]][:4]
            parts = t["list_sep"].join(f"{r['name']} {r['pq_kex']} / {r['n']}" for r in big)
            line = t["s_platforms"].format(k=int((done["cdn"] != "").sum()), n=n, parts=parts)
            if big and all(r["tls13"] > 0 and r["pq_kex"] == r["tls13"] for r in big):
                line += t["s_platforms_all"]
            md.append(line)
        if len(with_tls13):
            md.append(t["s_default"].format(k=hybrid_default, n=n, share=_share(hybrid_default, n)))
        if len(stalled):
            md.append(t["s_stalled"].format(k=len(stalled), names=_names(stalled["host"], t)))
        keys = done[done["key_type"] != ""]["key_type"].value_counts()
        if len(keys):
            parts = t["sep"].join(t["cert_count"].format(name=t["key_names"].get(k, k), k=v) for k, v in keys.items())
            classic = set(keys.index) <= {"RSA", "EC", "Ed25519"}
            md.append(t["s_certs"].format(total=int(keys.sum()), parts=parts, tail=t["cert_tail_classic"] if classic else t["period"]))
        md.append("")

        # 等级分布
        chart_grades(done, png("grades"), t)
        md += [f"## {t['grades']}", "", *figure("grades", t["grades"])]
        md += _table(t["h_grade"], [[g, span, int(counts.get(g, 0))] for g, span in GRADES])

        # 各项支持率
        chart_support(done, png("support"), t)
        md += [f"## {t['support']}", "", *figure("support", t["support"])]
        md += _table(
            t["h_support"],
            [[t["checks"][col][1], f"{int(done[col].sum())} / {n}", _share(int(done[col].sum()), n)] for col in CHECK_COLUMNS],
        )

        # 分类对比
        if cats:
            ranked = sorted(cats, key=lambda c: (c["pq_kex"] / c["n"], c["avg"]), reverse=True)
            chart_shares(ranked, png("categories"), t["cat_title"], t["cat_sub"], t)
            md += [f"## {t['categories']}", "", *figure("categories", t["categories"])]
            md += _table(
                t["h_cats"],
                [[c["name"], c["n"], f"{c['avg']:.0f}", f"{c['tls13']} / {c['n']}", f"{c['pq_kex']} / {c['n']}"] for c in cats],
            )

        # CDN 和托管平台
        if plats:
            chart_shares(plats, png("platforms"), t["plat_title"], t["plat_sub"], t, counts=True)
            md += [f"## {t['platforms']}", "", t["plat_intro"], "", *figure("platforms", t["platforms"])]
            md += _table(t["h_plat"], [[r["name"], r["n"], f"{r['tls13']} / {r['n']}", f"{r['pq_kex']} / {r['n']}"] for r in plats])

        # 握手细节
        sigs = done[done["sig_alg"] != ""]["sig_alg"].value_counts()
        if len(with_tls13) or len(sigs) or len(stalled) or len(skipped):
            md += [f"## {t['handshake']}", ""]
        if len(with_tls13):
            groups = with_tls13["default_group"].value_counts()
            md += [t["hs_groups"], ""]
            md += _table(t["h_groups"], [[g, t["hybrid"] if _is_hybrid(g) else t["classical"], k] for g, k in groups.items()])
            late = with_tls13[with_tls13["pq_kex"] & ~with_tls13["hybrid_default"]]
            if len(late):
                md += [t["hs_not_default"].format(k=len(late), names=_names(late["host"], t)), ""]
        if len(sigs):
            md += [t["hs_sigs"], ""]
            md += _table(t["h_sigs"], [[alg, k] for alg, k in sigs.items()])
            if not any(_is_pq_signature(alg) for alg in sigs.index):
                md += [t["hs_sigs_classic"], ""]
        if len(stalled):
            md += [t["hs_stalled"].format(k=len(stalled), names=_names(stalled["host"], t, limit=20)), ""]
        if len(skipped):
            md += [t["hs_skipped"].format(k=len(skipped), names=_names(skipped["host"], t, limit=20)), ""]

        # 证书
        lifetimes = done["lifetime"].dropna()
        if len(lifetimes):
            buckets = [int(((lifetimes >= low) & (lifetimes <= high)).sum()) for _, low, high in LIFETIMES]
            chart_lifetimes(buckets, png("lifetimes"), t)
            md += [f"## {t['certs']}", "", t["life_intro"], "", *figure("lifetimes", t["life_title"])]
            md += _table(t["h_life"], [[label, k] for (label, _, _), k in zip(LIFETIMES, buckets)])
            with_key = done[done["key_type"] != ""]
            key_counts = (with_key["key_type"] + " " + with_key["key_bits"]).value_counts()
            md += _table(t["h_keys"], [[k, v] for k, v in key_counts.items()])

    # 趋势
    if history:
        points = load_history(history)
        if points:
            md += [f"## {t['trend']}", ""]
            if len(points) > 1:
                if not n:
                    _use_fonts(lang, t["no_font"])
                chart_trend(points, png("trend"), t)
                md += figure("trend", t["trend"])
            else:
                md += [t["trend_one"], ""]
            def cell(p, col):
                return t["count_share"].format(k=p[col], n=p["n"], share=_share(p[col], p["n"]))

            md += _table(t["h_trend"], [[p["date"], p["n"], cell(p, "tls13"), cell(p, "pq_kex"), f"{p['avg']:.0f}"] for p in points])

    # 典型案例
    if n:
        md += [f"## {t['cases']}", ""]
        high, low = done["score"].max(), done["score"].min()
        md.append(t["highest"].format(s=high, names=_names(done[done["score"] == high]["host"], t)))
        md.append(t["lowest"].format(s=low, names=_names(done[done["score"] == low]["host"], t)))
        flagged = done[done["error"] != ""]
        if len(flagged):
            md.append(t["review"].format(k=len(flagged)))
            md += [f"    - {r.host}{t['colon']}{_error(r.error, t)}" for r in flagged.itertuples()]
    if len(failed):
        if not n:
            md += [f"## {t['cases']}", ""]
        md.append(t["not_measured"].format(k=len(failed)))
        md += [f"    - {r.host}{t['colon']}{_error(r.error, t)}" for r in failed.itertuples()]
    md.append("")

    # 全部结果
    if n:
        mark = {True: "✓", False: "✗"}
        rows = []
        for r in done.sort_values(["score", "host"], ascending=[False, True]).itertuples():
            key = f"{r.key_type} {r.key_bits}" if r.key_type else "?"
            days = t["days"].format(d=r.cert_lifetime_days) if r.cert_lifetime_days else "?"
            # 清单里写的主机名被带到了别的主机名（比如根域名跳到 www）：两个都写出来
            site = r.host if r.scanned_host in ("", r.host) else f"{r.host} → {r.scanned_host}"
            rows.append([site, category_name(r.category), r.score, r.grade, mark[r.tls13], mark[r.pq_kex], key, days, r.cdn])
        header = list(t["h_all"])
        drop = []
        if not (done["category"] != "").any():  # 没写分类就不要这一列
            drop.append(1)
        if not (done["cdn"] != "").any():  # 一个平台都没认出来（或者是旧结果）也不要这一列
            drop.append(8)
        header = [h for i, h in enumerate(header) if i not in drop]
        rows = [[c for i, c in enumerate(r) if i not in drop] for r in rows]
        md += [f"## {t['all']}", "", *_table(header, rows)]

    md += [f"## {t['notes']}", "", *t["note_lines"], ""]

    path = os.path.join(outdir, f"report{ext}.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(md))
    print(t["done"].format(path=path))
