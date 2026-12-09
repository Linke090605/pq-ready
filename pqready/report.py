"""报告：读 scan 输出的 CSV，画图并写一份 Markdown 报告。

输出到 outdir：report.md、grades.png（等级分布）、support.png（各项支持率）、
categories.png（分类对比，清单里写了 [分类] 才有）。
"""

from __future__ import annotations

import os

import matplotlib

matplotlib.use("Agg")  # 只存图片，不弹窗口

import matplotlib.pyplot as plt  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from matplotlib.patches import FancyBboxPatch, Rectangle  # noqa: E402

from . import score  # noqa: E402

GRADES = [("A", "≥ 85"), ("B", "65–84"), ("C", "40–64"), ("D", "< 40")]
CHECKS = [  # (列名, 图上的名字, 表里的名字)
    ("tls13", "TLS 1.3", "TLS 1.3"),
    ("pq_kex", "后量子密钥交换", "后量子密钥交换（混合组）"),
    ("short_cert", "证书有效期 ≤ 100 天", "证书有效期 ≤ 100 天"),
    ("strong_key", "证书密钥达标", "证书密钥达标（EC ≥ 256 位或 RSA ≥ 3072 位）"),
]

# ---------- 画图用的常量：颜色、尺寸都以像素计，存图时放大 2 倍 ----------
W = 720
INK, INK2 = "#191919", "#666666"  # 主要文字、次要文字
AXIS = "#c2c2c2"
BLUE, TRACK = "#257de0", "#cce3fd"  # 条和它的底槽（同一个蓝，浅一档）
GRADE_BLUES = {"A": "#0f4a96", "B": "#2370cd", "C": "#519ced", "D": "#84b9f3"}  # 同一个蓝，A 最深
CJK_FONTS = [
    "PingFang SC", "Hiragino Sans GB", "PingFang HK", "Heiti SC", "Heiti TC", "STHeiti",
    "Arial Unicode MS", "Songti SC", "Microsoft YaHei", "SimHei", "Noto Sans CJK SC",
    "Noto Sans SC", "Source Han Sans SC", "Noto Sans CJK JP", "WenQuanYi Micro Hei",
]


# ---------- 读数据 ----------

def _key_points(key_type: str, bits: float) -> int:
    """证书密钥这一项得几分（直接用 score.py 的规则，免得两边不一致）。"""
    if not key_type or bits != bits:  # bits != bits：是 NaN
        return 0
    return score.score(score.SiteResult(False, False, None, key_type, int(bits)))


def load(results_csv: str) -> tuple[pd.DataFrame, pd.DataFrame]:
    """读结果，返回 (测出结果的行, 没测成的行)。"""
    df = pd.read_csv(results_csv, dtype=str, keep_default_na=False)
    for col in ("category", "scanned_at", "scanned_host"):  # 早期的结果文件没有这几列
        if col not in df:
            df[col] = ""
    done = df[df["score"] != ""].copy()
    done["score"] = done["score"].astype(int)
    done["tls13"] = done["tls13"] == "True"
    done["pq_kex"] = done["pq_kex"] == "True"
    done["short_cert"] = pd.to_numeric(done["cert_lifetime_days"], errors="coerce") <= 100
    bits = pd.to_numeric(done["key_bits"], errors="coerce")
    done["strong_key"] = [_key_points(t, b) == 10 for t, b in zip(done["key_type"], bits)]
    return done, df[df["score"] == ""]


def by_category(done: pd.DataFrame) -> list[dict]:
    """每个分类一行：网站数、平均分、两项支持数。没写分类就返回空列表。"""
    if not (done["category"] != "").any():
        return []
    rows = []
    for name, group in done.groupby(done["category"].replace("", "未分类"), sort=False):
        rows.append({
            "name": name, "n": len(group), "avg": group["score"].mean(),
            "tls13": int(group["tls13"].sum()), "pq_kex": int(group["pq_kex"].sum()),
        })
    return rows


# ---------- 画图 ----------

def _use_cjk_font() -> None:
    installed = {f.name for f in font_manager.fontManager.ttflist}
    font = next((name for name in CJK_FONTS if name in installed), None)
    if font is None:
        print("提示：没找到中文字体，图里的中文会显示成方框")
        return
    plt.rcParams["font.family"] = [font]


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


def chart_grades(done: pd.DataFrame, path: str) -> None:
    counts = done["grade"].value_counts()
    fig, ax = _canvas(310)
    _text(ax, 24, 30, "等级分布", size=15)
    _text(ax, 24, 52, f"{len(done)} 个测出结果的网站，按总分分成四档", size=12, color=INK2)
    base, top = 240, 100  # 基线和最高的柱顶
    biggest = max(int(counts.max()), 1)
    for i, (grade, span) in enumerate(GRADES):
        n = int(counts.get(grade, 0))
        cx = 180 + i * 120
        height = (base - top) * n / biggest
        _bar(ax, cx - 12, base - height, 24, height, GRADE_BLUES[grade], tip="top")
        _text(ax, cx, base - height - 14, str(n), size=14, ha="center")
        _text(ax, cx, base + 22, grade, size=15, ha="center")
        _text(ax, cx, base + 42, f"{span} 分", size=11, color=INK2, ha="center")
    ax.plot([120, 600], [base, base], color=AXIS, linewidth=0.72)
    _save(fig, path)


def chart_support(done: pd.DataFrame, path: str) -> None:
    n = len(done)
    fig, ax = _canvas(84 + 40 * len(CHECKS) + 8)
    _text(ax, 24, 30, "各项检测的支持率", size=15)
    _text(ax, 24, 52, f"{n} 个测出结果的网站里，每一项有多少比例支持", size=12, color=INK2)
    for i, (col, label, _) in enumerate(CHECKS):
        y = 96 + 40 * i
        share = done[col].sum() / n
        _text(ax, 24, y, label)
        _meter(ax, 190, y, W - 190 - 80, share)
        _text(ax, W - 24, y, f"{round(100 * share)}%", ha="right")
    _save(fig, path)


def chart_categories(cats: list[dict], path: str) -> None:
    cats = sorted(cats, key=lambda c: (c["pq_kex"] / c["n"], c["avg"]), reverse=True)
    gutter = min(220, max(96, 24 + max(_width(c["name"]) for c in cats)))  # 左边留给分类名
    panel = (W - 24 - gutter - 24 - 32) / 2  # 两栏，各放一项；栏间距 32
    fig, ax = _canvas(108 + 36 * len(cats) + 8)
    _text(ax, 24, 30, "各类网站对比", size=15)
    _text(ax, 24, 52, "每一类里支持的网站比例，按后量子密钥交换从高到低排", size=12, color=INK2)
    for k, (col, label) in enumerate([("pq_kex", "后量子密钥交换"), ("tls13", "TLS 1.3")]):
        x = gutter + k * (panel + 32)
        _text(ax, x, 88, label, size=12, color=INK2)
        for i, c in enumerate(cats):
            y = 118 + 36 * i
            share = c[col] / c["n"]
            _meter(ax, x, y, panel - 52, share)
            _text(ax, x + panel - 44, y, f"{round(100 * share)}%")
    for i, c in enumerate(cats):
        _text(ax, 24, 118 + 36 * i, c["name"])
    _save(fig, path)


def _width(s: str) -> float:
    """粗略估计一段 13 像素文字有多宽：中文按 13 像素一个字，英文数字按 7.5。"""
    return sum(13 if ord(ch) > 0x2E7F else 7.5 for ch in s)


# ---------- 写 Markdown ----------

def _table(header: list[str], rows: list[list]) -> list[str]:
    def line(cells):
        return "| " + " | ".join(str(c).replace("|", "\\|") for c in cells) + " |"

    return [line(header), line(["---"] * len(header)), *(line(r) for r in rows), ""]


def _share(k: int, n: int) -> str:
    return f"{round(100 * k / n)}%"


def _names(hosts, limit: int = 6) -> str:
    hosts = list(hosts)
    more = f" 等 {len(hosts)} 个" if len(hosts) > limit else ""
    return "、".join(hosts[:limit]) + more


def _clip(s: str, limit: int = 160) -> str:
    return s if len(s) <= limit else s[: limit - 1] + "…"


def make_report(results_csv: str, outdir: str) -> None:
    """生成报告：outdir/report.md 和几张图。"""
    done, failed = load(results_csv)
    os.makedirs(outdir, exist_ok=True)
    for name in ("grades.png", "support.png", "categories.png"):  # 先清掉上一次的图，免得和这次的结果对不上
        old = os.path.join(outdir, name)
        if os.path.exists(old):
            os.remove(old)
    n, total = len(done), len(done) + len(failed)
    md = ["# PQ-Ready 扫描报告", ""]

    times = sorted(t for t in pd.concat([done["scanned_at"], failed["scanned_at"]]) if t)
    if times:
        md += [f"扫描时间：{times[0][:16].replace('T', ' ')} 到 {times[-1][11:16]}（UTC）", ""]
    md += [f"共扫描 {total} 个网站，{n} 个测出了结果，{len(failed)} 个没测成。", ""]

    if n:
        _use_cjk_font()
        cats = by_category(done)
        counts = done["grade"].value_counts()
        pq, tls13 = int(done["pq_kex"].sum()), int(done["tls13"].sum())

        # 摘要
        md += ["## 摘要", ""]
        md.append(f"- **后量子密钥交换**：{pq} / {n}（{_share(pq, n)}）能用后量子混合组完成握手。")
        md.append(f"- **TLS 1.3**：{tls13} / {n}（{_share(tls13, n)}）支持。")
        grades = "，".join(f"{g} {int(counts.get(g, 0))} 个" for g, _ in GRADES)
        md.append(f"- **等级**：{grades}；平均 {done['score'].mean():.0f} 分。")
        if len(cats) > 1:
            ranked = sorted(cats, key=lambda c: (c["pq_kex"] / c["n"], c["avg"]), reverse=True)
            best, worst = ranked[0], ranked[-1]
            md.append(
                f"- **分类**：后量子密钥交换支持率最高的是{best['name']}（{best['pq_kex']} / {best['n']}），"
                f"最低的是{worst['name']}（{worst['pq_kex']} / {worst['n']}）。"
            )
        keys = done[done["key_type"] != ""]["key_type"].value_counts()
        if len(keys):
            names = {"RSA": "RSA", "EC": "椭圆曲线"}
            parts = "，".join(f"{names.get(k, k)} {v} 张" for k, v in keys.items())
            classic = set(keys.index) <= {"RSA", "EC", "Ed25519"}
            tail = "，没有后量子签名算法。支持后量子密钥交换，不等于证书签名已经是后量子的。" if classic else "。"
            md.append(f"- **证书**：{int(keys.sum())} 张证书的公钥，{parts}{tail}")
        md.append("")

        # 等级分布
        chart_grades(done, os.path.join(outdir, "grades.png"))
        md += ["## 等级分布", "", "![等级分布](grades.png)", ""]
        md += _table(["等级", "分数", "网站数"], [[g, span, int(counts.get(g, 0))] for g, span in GRADES])

        # 各项支持率
        chart_support(done, os.path.join(outdir, "support.png"))
        md += ["## 各项支持率", "", "![各项支持率](support.png)", ""]
        md += _table(
            ["检测项", "支持的网站", "比例"],
            [[name, f"{int(done[col].sum())} / {n}", _share(int(done[col].sum()), n)] for col, _, name in CHECKS],
        )

        # 分类对比
        if cats:
            chart_categories(cats, os.path.join(outdir, "categories.png"))
            md += ["## 分类对比", "", "![分类对比](categories.png)", ""]
            md += _table(
                ["分类", "网站数", "平均分", "TLS 1.3", "后量子密钥交换"],
                [[c["name"], c["n"], f"{c['avg']:.0f}", f"{c['tls13']} / {c['n']}", f"{c['pq_kex']} / {c['n']}"] for c in cats],
            )

        # 典型案例
        md += ["## 典型案例", ""]
        high, low = done["score"].max(), done["score"].min()
        md.append(f"- **最高分 {high}**：{_names(done[done['score'] == high]['host'])}")
        md.append(f"- **最低分 {low}**：{_names(done[done['score'] == low]['host'])}")
        flagged = done[done["error"] != ""]
        if len(flagged):
            md.append(f"- **需要复查（{len(flagged)} 个）**：有步骤没测成，那一项按不支持算。")
            md += [f"    - {r.host}：{_clip(r.error)}" for r in flagged.itertuples()]
    if len(failed):
        if not n:
            md += ["## 典型案例", ""]
        md.append(f"- **没测成（{len(failed)} 个）**：")
        md += [f"    - {r.host}：{_clip(r.error)}" for r in failed.itertuples()]
    md.append("")

    # 全部结果
    if n:
        mark = {True: "✓", False: "✗"}
        rows = []
        for r in done.sort_values(["score", "host"], ascending=[False, True]).itertuples():
            key = f"{r.key_type} {r.key_bits}" if r.key_type else "?"
            days = f"{r.cert_lifetime_days} 天" if r.cert_lifetime_days else "?"
            # 清单里写的主机名被带到了别的主机名（比如根域名跳到 www）：两个都写出来
            site = r.host if r.scanned_host in ("", r.host) else f"{r.host} → {r.scanned_host}"
            rows.append([site, r.category, r.score, r.grade, mark[r.tls13], mark[r.pq_kex], key, days])
        header = ["网站", "分类", "分数", "等级", "TLS 1.3", "后量子密钥交换", "证书密钥", "证书有效期"]
        if not (done["category"] != "").any():  # 没写分类就不要这一列
            header.pop(1)
            rows = [r[:1] + r[2:] for r in rows]
        md += ["## 全部结果", "", *_table(header, rows)]

    md += [
        "## 说明",
        "",
        "- 清单里的主机名如果在 X 和 www.X 之间跳转（比如根域名跳到 www），测的是跳转后的那个；跳去别的主机名不跟。",
        "- 网站放在 CDN 后面时，测到的是 CDN 节点的配置，不一定是网站自己的服务器。",
        "- 结果只代表扫描那一刻、从扫描所在的网络看到的情况。很多网站会按访问者的位置分配不同的节点，换个地方测可能不一样。",
        "- “后量子密钥交换”指能用后量子混合组（X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024 之一）完成 TLS 1.3 握手，防的是“先存后解”。它不代表证书和握手签名也是后量子的，那要看“证书密钥”一栏。",
        "- 评分：后量子密钥交换 50 分，TLS 1.3 20 分，证书有效期最多 20 分，证书密钥最多 10 分。A ≥ 85，B 65–84，C 40–64，D < 40。",
        "",
    ]

    path = os.path.join(outdir, "report.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(md))
    print(f"报告写好了：{path}")
