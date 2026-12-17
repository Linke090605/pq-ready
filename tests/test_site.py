"""公开网页生成器（pqready/site.py）的测试。只测数据和拼出来的 HTML，不开浏览器。"""

import ast
import base64
import csv
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from pqready import guard, report, site
from pqready.__main__ import main
from pqready.scan import COLUMNS

NOW = datetime(2026, 12, 14, 15, 0, tzinfo=timezone.utc)


def row(host, **fields):
    """一行测出了结果的扫描记录：默认支持后量子、A 档。"""
    r = dict.fromkeys(COLUMNS, "")
    r.update(
        host=host, scanned_host=host, category="金融", ip="203.0.113.7", http_status="200", cdn="Cloudflare",
        tls13="True", tls_version="TLSv1.3", pq_kex="True", pq_group="X25519MLKEM768", default_group="X25519MLKEM768",
        sig_alg="ecdsa_secp256r1_sha256", key_type="EC", key_bits="256", curve="secp256r1", cert_lifetime_days="90",
        days_left="60", issuer="CN=WE1,O=Google Trust Services,C=US", chain="EC 256 / EC 384", score="95", grade="A",
        tls13_how="ok", pq_how="ok", scanned_at="2026-12-14T14:20:00Z",
    )
    r.update(fields)
    return r


def classic(host, **fields):
    """有 TLS 1.3、没有后量子。"""
    return row(host, **{**dict(pq_kex="False", pq_group="", default_group="X25519", pq_how="alert 40", score="45", grade="C"), **fields})


def old_tls(host, **fields):
    """没有 TLS 1.3。"""
    base = dict(tls13="False", tls_version="TLSv1.2", pq_kex="False", pq_group="", default_group="", sig_alg="", pq_how="",
                tls13_how="alert 70", key_type="RSA", key_bits="2048", curve="", cert_lifetime_days="397", score="5", grade="D")
    return row(host, **{**base, **fields})


def failed(host, **fields):
    """没测成：没有分数，只有错误信息。"""
    r = dict.fromkeys(COLUMNS, "")
    r.update(host=host, category="金融", error="连不上：超时（10 秒）", scanned_at="2026-12-14T14:21:00Z")
    r.update(fields)
    return r


def write_csv(path, rows, columns=COLUMNS):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return str(path)


def rows_of(tmp_path, rows, name="r.csv", columns=COLUMNS):
    return site.read_rows(write_csv(tmp_path / name, rows, columns))


def embedded(html):
    """从生成的 HTML 里取出嵌进去的数据。"""
    return json.loads(re.search(r'<script type="application/json" id="pq-data">(.*?)</script>', html, re.S).group(1))


def sha256(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


# ---------- 读数据、分状态、算分 ----------

def test_state_has_four_values(tmp_path):
    rows = rows_of(tmp_path, [row("a.com"), classic("b.com"), old_tls("c.com"), failed("d.com")])
    assert [site.state(r) for r in rows] == [0, 1, 2, 3]


def test_points_add_up_to_the_score(tmp_path):
    rows = rows_of(tmp_path, [row("a.com"), classic("b.com"), old_tls("c.com"), row("d.com", cert_lifetime_days="30", score="100")])
    assert [site.points(r) for r in rows] == [[50, 20, 15, 10], [0, 20, 15, 10], [0, 0, 0, 5], [50, 20, 20, 10]]
    assert all(sum(site.points(r)) == int(r["score"]) for r in rows)
    assert site.MAX_POINTS == [50, 20, 20, 10]


def test_old_result_files_miss_columns(tmp_path):
    old_columns = [c for c in COLUMNS if c not in ("cdn", "ip", "ip_skipped", "default_group")]
    r = rows_of(tmp_path, [row("a.com")], columns=old_columns)[0]
    assert r["cdn"] == "" and r["ip_skipped"] == ""  # 缺的列读出来是空的
    assert not r.has("cdn") and r.has("host")


def test_read_rows_accepts_a_bom(tmp_path):
    path = tmp_path / "bom.csv"
    path.write_text("﻿host,score\na.com,95\n", encoding="utf-8")
    assert site.read_rows(str(path))[0]["host"] == "a.com"


def test_tables_match_the_report():
    """英文分类名、英文错误信息、小平台的门槛，和报告用的是同一套。"""
    assert site.CATEGORY_EN == report.TEXT["en"]["category_names"]
    assert site.ERRORS_EN == report.TEXT["en"]["errors"]
    assert site.MIN_PLATFORM_SITES == report.MIN_PLATFORM_SITES


# ---------- 分类、平台 ----------

def test_categories_sorted_by_pq_share(tmp_path):
    rows = rows_of(tmp_path, [
        row("a.com", category="大学"), classic("b.com", category="大学"),
        row("c.com", category="金融"), row("d.com", category="金融"), failed("e.com", category="金融"),
        old_tls("f.com", category=""),
    ])
    cats = site.categories(rows)
    assert [(c["zh"], c["en"], c["n"], c["pq"], c["t13"], c["failed"]) for c in cats] == [
        ("金融", "Finance", 2, 2, 2, 1), ("大学", "Universities", 2, 1, 2, 0), ("未分类", "Uncategorized", 1, 0, 0, 0),
    ]


def test_small_platforms_fold_into_other(tmp_path):
    rows = rows_of(tmp_path, [
        *[row(f"cf{i}.com", cdn="Cloudflare") for i in range(4)],
        *[classic(f"tc{i}.com", cdn="Tencent Cloud") for i in range(3)],
        row("n1.com", cdn="Netlify"), classic("b1.com", cdn="Baidu"),
        row("w1.com", cdn="Wangsu"), classic("w2.com", cdn="Wangsu"),  # 两个网站：不到 3 个，也并进“其他平台”
        row("u1.com", cdn=""), failed("u2.com"),
    ])
    plats = site.platforms(rows)
    assert [(p["id"], p["n"], p["pq"]) for p in plats] == [("Cloudflare", 4, 4), ("Tencent Cloud", 3, 0), ("_other", 4, 2), ("_unknown", 1, 1)]
    assert plats[-1]["failed"] == 1  # 没测成的没有平台，算在“没认出来”里

    data = site.build_data(rows, "2026-12-14", [], False, "x")
    by_host = {s["h"]: s for s in data["sites"]}
    assert data["platforms"][by_host["n1.com"]["p"]]["id"] == "_other" and by_host["n1.com"]["pn"] == "Netlify"
    assert data["platforms"][by_host["u1.com"]["p"]]["id"] == "_unknown" and "pn" not in by_host["u1.com"]
    assert data["platforms"][by_host["u2.com"]["p"]]["id"] == "_unknown"


# ---------- 一个网站的记录 ----------

def test_site_record_keeps_only_public_fields(tmp_path):
    rows = rows_of(tmp_path, [
        row("a.com", scanned_host="www.a.com", ip="203.0.113.7", ip_skipped="203.0.113.8 203.0.113.9", server="x" * 300,
            redirect="login.example.net", days_left="0"),
        failed("b.com", ip="198.51.100.4"),
    ])
    data = site.build_data(rows, "2026-12-14", [], False, "x")
    a, b = data["sites"]
    assert a["sh"] == "www.a.com" and a["skip"] == 2 and a["iss"] == "Google Trust Services" and a["tv"] == "1.3"
    assert a["pts"] == [50, 20, 15, 10] and a["sc"] == 95 and a["g"] == "A" and a["kb"] == 256 and a["life"] == 90
    assert a["left"] == 0  # 0 天也要留着，不能当成“没读到”
    assert len(a["srv"]) == 60 and a["srv"].endswith("…")
    assert a["rd"] == "login.example.net" and a["at"] == "2026-12-14 14:20"
    assert "via" not in a and "err" not in a  # 空的字段不写
    assert b == {"h": "b.com", "c": 0, "p": 1, "s": 3, "err": "连不上：超时（10 秒）", "err_en": "could not connect: timed out (10 s)", "at": "2026-12-14 14:21"}
    assert "203.0.113" not in json.dumps(data) and "198.51.100" not in json.dumps(data)  # IP 地址不进网页


def test_issuer_shows_the_organization():
    assert site._issuer("CN=R11,O=Let's Encrypt,C=US") == "Let's Encrypt"
    assert site._issuer("CN=Example CA") == "Example CA"
    assert site._issuer(r"CN=X,O=Example\, Inc.,C=US") == "Example, Inc."
    assert site._issuer("") == ""


# ---------- 两次扫描之间的变化 ----------

def test_changes_between_two_scans(tmp_path):
    prev = rows_of(tmp_path, [
        classic("gained.com", cdn="Wangsu"), row("lost.com"), old_tls("tls.com"), row("grade.com"),
        row("moved.com", cdn="Azure"), row("same.com"), row("gone.com"), row("broke.com"), failed("fixed.com"),
    ], "prev.csv")
    cur = rows_of(tmp_path, [
        row("gained.com", cdn="Akamai"), classic("lost.com"), classic("tls.com"), row("grade.com", score="70", grade="B"),
        row("moved.com", cdn="Akamai"), row("same.com"), failed("broke.com"), row("fixed.com"), row("new.com"),
    ], "cur.csv")
    events = {e["h"]: {k: v for k, v in e.items() if k not in ("d", "h")} for e in site.changes(prev, cur, "2026-12-14")}
    assert events == {
        "gained.com": {"f": "pq", "b": True, "pa": "Wangsu", "pb": "Akamai"},  # 平台一起换了，记在同一条里
        "lost.com": {"f": "pq", "b": False},
        "tls.com": {"f": "t13", "b": True},
        "grade.com": {"f": "grade", "a": "A", "b": "B"},
        "broke.com": {"f": "measured", "b": False},
        "fixed.com": {"f": "measured", "b": True},
        "new.com": {"f": "added"},
        "gone.com": {"f": "removed"},
    }  # moved.com 只是平台变了，不记；same.com 没变
    assert all(e["d"] == "2026-12-14" for e in site.changes(prev, cur, "2026-12-14"))


def test_grade_change_is_not_repeated_next_to_a_pq_change(tmp_path):
    prev = rows_of(tmp_path, [classic("a.com")], "prev.csv")
    cur = rows_of(tmp_path, [row("a.com")], "cur.csv")
    assert [e["f"] for e in site.changes(prev, cur, "d")] == ["pq"]  # 等级跟着变了，但那是同一件事


def test_platform_note_needs_the_column_in_both_files(tmp_path):
    old_columns = [c for c in COLUMNS if c != "cdn"]
    prev = rows_of(tmp_path, [classic("a.com")], "prev.csv", old_columns)
    cur = rows_of(tmp_path, [row("a.com", cdn="Akamai")], "cur.csv")
    assert site.changes(prev, cur, "d") == [{"d": "d", "h": "a.com", "f": "pq", "b": True}]


# ---------- 整份数据 ----------

def test_build_data_counts_trend_and_events(tmp_path):
    first = rows_of(tmp_path, [classic("a.com"), classic("b.com"), old_tls("c.com")], "1.csv")
    second = rows_of(tmp_path, [row("a.com"), classic("b.com"), old_tls("c.com")], "2.csv")
    third = rows_of(tmp_path, [row("a.com"), row("b.com", sig_alg="mldsa65"), old_tls("c.com"), failed("d.com")], "3.csv")
    data = site.build_data(third, "2026-12-14", [("2026-11-30", first), ("2026-12-07", second)], True, "2026-12-14 15:00")

    assert data["scan"] == {"date": "2026-12-14", "total": 4, "n": 3, "failed": 1, "start": "2026-12-14 14:20", "end": "14:21"}
    assert data["counts"] == {"pq": 2, "t13only": 0, "none": 1, "avg": 65.0, "grades": {"A": 2, "B": 0, "C": 0, "D": 1}, "sig_known": 2, "pq_sig": 1}
    assert [(p["d"], p["n"], p["pq"], p["t13"]) for p in data["trend"]] == [("2026-11-30", 3, 0, 2), ("2026-12-07", 3, 1, 2), ("2026-12-14", 3, 2, 2)]
    assert data["prev"] == "2026-12-07" and data["automated"] is True and data["generated"] == "2026-12-14 15:00"
    assert [(e["d"], e["h"], e["f"]) for e in data["events"]] == [
        ("2026-12-07", "a.com", "pq"), ("2026-12-14", "b.com", "pq"), ("2026-12-14", "d.com", "added"),
    ]
    assert [s["s"] for s in data["sites"]] == [0, 0, 2, 3]


def test_build_data_without_history_or_rows(tmp_path):
    data = site.build_data(rows_of(tmp_path, [row("a.com")]), "2026-12-14", [], False, "x")
    assert data["prev"] is None and data["events"] == [] and len(data["trend"]) == 1
    assert site.build_data([], "", [], False, "x") == {"v": 1, "repo": site.REPO, "automated": False, "generated": "x", "scan": None}


def test_only_recent_scans_keep_their_change_log(tmp_path, monkeypatch):
    monkeypatch.setattr(site, "MAX_CHANGE_SCANS", 2)
    flip = [rows_of(tmp_path, [row("a.com") if i % 2 else classic("a.com")], f"{i}.csv") for i in range(6)]
    data = site.build_data(flip[5], "d5", [(f"d{i}", flip[i]) for i in range(5)], False, "x")
    assert [e["d"] for e in data["events"]] == ["d4", "d5"] and len(data["trend"]) == 6  # 趋势留全部，变化只留最近两次


# ---------- 拼出来的 HTML ----------

HOSTILE = '</script><script>alert(1)</script><img src=x onerror=alert(2)>'


def test_render_cannot_be_broken_by_scanned_strings(tmp_path):
    rows = rows_of(tmp_path, [row("a.com", server=HOSTILE, via="__JS__ __CSS__ __CSP__ __DATA__ & <b>", issuer=f"O={HOSTILE}", cname="x y")])
    data = site.build_data(rows, "2026-12-14", [], False, "x")
    html = site.render(data)

    assert HOSTILE not in html and "<img" not in html and "<b>" not in html
    assert html.count("<script") == 3 and html.count("</script>") == 3  # 数据、共用的结果显示、页面脚本；数据里的标签进不来
    assert " " not in html
    back = embedded(html)
    assert back == json.loads(json.dumps(data))  # 转义只是为了安全，读回来一个字不差
    assert back["sites"][0]["via"] == "__JS__ __CSS__ __CSP__ __DATA__ & <b>"  # 数据里的记号没有被当成占位符换掉
    assert back["sites"][0]["srv"].startswith("</script><script>")


def test_content_security_policy_matches_the_page(tmp_path):
    html = site.render(site.build_data([], "", [], False, "x"))
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
    script = re.findall(r"<script>(.*?)</script>", html, re.S)
    style = re.findall(r"<style>(.*?)</style>", html, re.S)
    assert len(script) == 2 and len(style) == 1  # 共用的结果显示（detail.js），然后是页面自己的脚本
    assert script == [(site.PAGE / "detail.js").read_text(encoding="utf-8"), (site.PAGE / "page.js").read_text(encoding="utf-8")]
    assert csp == (
        f"default-src 'none'; script-src {sha256(script[0])} {sha256(script[1])}; style-src {sha256(style[0])}; img-src data:; "
        "base-uri 'none'; form-action 'none'"
    )
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp


def test_page_loads_nothing_from_outside(tmp_path):
    html = site.render(site.build_data(rows_of(tmp_path, [row("a.com")]), "2026-12-14", [], False, "x"))
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", html)  # 没有外链的脚本、样式、图片、字体
    assert "@import" not in html and "url(" not in html
    assert not re.search(r"\sstyle\s*=", html.split('<script type="application/json"')[0])  # 行内 style 会被内容安全策略拦掉


def test_page_files_are_safe_to_assemble():
    js = (site.PAGE / "page.js").read_text(encoding="utf-8")
    detail = (site.PAGE / "detail.js").read_text(encoding="utf-8")
    css = (site.PAGE / "page.css").read_text(encoding="utf-8")
    html = (site.PAGE / "page.html").read_text(encoding="utf-8")
    for mark in ("__CSP__", "__CSS__", "__DETAIL__", "__JS__", "__DATA__"):
        assert mark not in js and mark not in detail and mark not in css and html.count(mark) == 1
    assert "</script" not in js.lower() and "</script" not in detail.lower() and "</style" not in css.lower()
    # 脚本里不许出现能把字符串当 HTML 或代码执行的写法
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute('style'", 'setAttribute("style"'):
        assert banned not in js and banned not in detail, banned


def test_both_languages_have_the_same_texts():
    """page.js 里中文和英文两份文字的键要一样多，不然切换语言会出现空白。"""
    js = (site.PAGE / "page.js").read_text(encoding="utf-8")
    zh = js[js.index("  zh: {"):js.index("  en: {")]
    en = js[js.index("  en: {"):js.index("// ---------- 状态")]
    keys = lambda block: re.findall(r"^    (\w+):", block, re.M)
    assert keys(zh) == keys(en) and len(keys(zh)) > 45


def text_keys(name, end):
    """一个脚本里中文、英文两份文字各有哪些键（每行开头的那个）。"""
    js = (site.PAGE / name).read_text(encoding="utf-8")
    zh = js[js.index("  zh: {"):js.index("  en: {")]
    en = js[js.index("  en: {"):js.index(end)]
    keys = lambda block: re.findall(r"^    (\w+):", block, re.M)
    return keys(zh), keys(en)


def test_shared_result_texts_exist_in_both_languages_and_only_once():
    """检测结果用到的词只在 detail.js 里有一份：两个页面的脚本里不能再各写一份，不然改了一边另一边对不上。"""
    zh, en = text_keys("detail.js", "const MAX")
    assert zh == en and len(zh) >= 18
    for name, end in (("page.js", "// ---------- 状态"), ("app.js", "// ---------- 状态")):
        own, _ = text_keys(name, end)
        assert not set(own) & set(zh), (name, set(own) & set(zh))


def test_site_module_needs_only_the_standard_library():
    """生成网页的机器上可能没装 pandas，这个模块不能依赖它。"""
    tree = ast.parse(Path(site.__file__).read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add("." + (node.module or "") if node.level else node.module.split(".")[0])
    assert imported <= {"__future__", "base64", "csv", "hashlib", "json", "os", "re", "datetime", "pathlib", "."}


# ---------- 命令 ----------

def test_build_from_a_result_file(tmp_path, capsys):
    results = write_csv(tmp_path / "results.csv", [row("a.com"), classic("b.com")])
    write_csv(tmp_path / "history" / "2026-12-07.csv", [classic("a.com", scanned_at="2026-12-07T14:20:00Z"), classic("b.com")])
    write_csv(tmp_path / "history" / "2026-12-21.csv", [row("a.com"), row("b.com")])  # 比这次还晚的，不算“以前”
    (tmp_path / "history" / "notes.txt").write_text("不是结果文件", encoding="utf-8")
    out = tmp_path / "out"

    assert site.build(results, str(out), history=str(tmp_path / "history"), automated=False, now=NOW) == 0
    data = embedded((out / "index.html").read_text(encoding="utf-8"))
    assert data["scan"]["date"] == "2026-12-14" and data["prev"] == "2026-12-07"
    assert [p["d"] for p in data["trend"]] == ["2026-12-07", "2026-12-14"]
    assert [(e["h"], e["f"]) for e in data["events"]] == [("a.com", "pq")]
    assert data["generated"] == "2026-12-14 15:00" and data["automated"] is False
    assert "网页写好了" in capsys.readouterr().out


def test_build_uses_the_latest_scan_in_history(tmp_path):
    write_csv(tmp_path / "history" / "2026-12-07.csv", [classic("a.com")])
    write_csv(tmp_path / "history" / "2026-12-14.csv", [row("a.com")])
    assert site.build(None, str(tmp_path / "out"), history=str(tmp_path / "history"), now=NOW) == 0
    data = embedded((tmp_path / "out" / "index.html").read_text(encoding="utf-8"))
    assert data["scan"]["date"] == "2026-12-14" and data["prev"] == "2026-12-07" and data["counts"]["pq"] == 1


def test_build_with_empty_history_writes_a_placeholder(tmp_path, capsys):
    (tmp_path / "history").mkdir()
    assert site.build(None, str(tmp_path / "out"), history=str(tmp_path / "history"), now=NOW) == 0
    assert embedded((tmp_path / "out" / "index.html").read_text(encoding="utf-8"))["scan"] is None
    assert "占位页面" in capsys.readouterr().out


def test_build_without_any_input_fails(tmp_path, capsys):
    assert site.build(None, str(tmp_path / "out")) == 2
    assert not (tmp_path / "out").exists()
    assert "结果文件" in capsys.readouterr().out


@pytest.mark.parametrize("value, expected", [("true", True), ("", False)])
def test_automated_follows_github_actions(tmp_path, monkeypatch, value, expected):
    monkeypatch.setenv("GITHUB_ACTIONS", value)
    results = write_csv(tmp_path / "results.csv", [row("a.com")])
    site.build(results, str(tmp_path / "out"), now=NOW)
    assert embedded((tmp_path / "out" / "index.html").read_text(encoding="utf-8"))["automated"] is expected


def test_result_file_without_times_uses_today(tmp_path):
    results = write_csv(tmp_path / "results.csv", [row("a.com", scanned_at="")])
    site.build(results, str(tmp_path / "out"), now=NOW)
    assert embedded((tmp_path / "out" / "index.html").read_text(encoding="utf-8"))["scan"]["date"] == "2026-12-14"


def test_command_line(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.chdir(tmp_path)  # 不受项目根目录里那份 site.config.json 的影响
    results = write_csv(tmp_path / "results.csv", [row("a.com")])
    assert main(["site", results, "-o", str(tmp_path / "out")]) == 0
    assert (tmp_path / "out" / "index.html").exists()
    assert main(["site", "-o", str(tmp_path / "none")]) == 2


# ---------- “我的域名”那一页和它的配置 ----------

CONFIG = {"supabase_url": "https://abcdefghijklmnopqrst.supabase.co", "supabase_key": "sb_publishable_abcdefghij1234567890"}


def old_style_key(role):
    """旧式的 Supabase 密钥：一个 JWT，中间那段写着角色。"""
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f'{part({"alg": "HS256", "typ": "JWT"})}.{part({"iss": "supabase", "ref": "abcdefghijklmnopqrst", "role": role})}.c2lnbmF0dXJl'


def write_config(tmp_path, name="site.config.json", **changes):
    path = tmp_path / name
    path.write_text(json.dumps({**CONFIG, **changes}), encoding="utf-8")
    return str(path)


def test_config_is_read_and_tidied(tmp_path):
    path = write_config(tmp_path, supabase_url=" https://abcdefghijklmnopqrst.supabase.co/ ", supabase_key=" sb_publishable_abcdefghij1234567890\n")
    assert site.read_config(path) == {"url": "https://abcdefghijklmnopqrst.supabase.co", "key": "sb_publishable_abcdefghij1234567890"}
    assert site.read_config(write_config(tmp_path, supabase_key=old_style_key("anon")))["key"].count(".") == 2  # 旧式的公开密钥也认


@pytest.mark.parametrize("key", ["sb_secret_abcdefghij1234567890", old_style_key("service_role")])
def test_a_secret_key_is_refused(tmp_path, capsys, key):
    path = write_config(tmp_path, supabase_key=key)
    with pytest.raises(site.ConfigError, match="服务端密钥"):
        site.read_config(path)
    results = write_csv(tmp_path / "results.csv", [row("a.com")])
    assert site.build(results, str(tmp_path / "out"), config=path, now=NOW) == 1
    assert not (tmp_path / "out").exists()  # 一个文件都不写：带着服务端密钥的网页不能出现在任何地方
    assert "服务端密钥" in capsys.readouterr().out


@pytest.mark.parametrize("changes", [
    {"supabase_url": "http://abcdefghijklmnopqrst.supabase.co"}, {"supabase_url": "https://example.com"},
    {"supabase_url": "https://abcdefghijklmnopqrst.supabase.co.evil.example"}, {"supabase_url": "https://abcdefghijklmnopqrst.supabase.co/rest; script-src *"},
    {"supabase_url": ""}, {"supabase_key": ""}, {"supabase_key": "abc"}, {"supabase_key": old_style_key("authenticated")}, {"supabase_key": "a.b.c"},
])
def test_bad_config_is_refused(tmp_path, changes):
    with pytest.raises(site.ConfigError):
        site.read_config(write_config(tmp_path, **changes))


def test_unreadable_config_is_refused(tmp_path):
    for text in ("not json", "[]", '"text"'):
        (tmp_path / "c.json").write_text(text, encoding="utf-8")
        with pytest.raises(site.ConfigError):
            site.read_config(str(tmp_path / "c.json"))
    with pytest.raises(site.ConfigError):
        site.read_config(str(tmp_path / "missing.json"))


def test_app_page_is_built_only_with_a_config(tmp_path):
    results = write_csv(tmp_path / "results.csv", [row("a.com")])
    assert site.build(results, str(tmp_path / "plain"), now=NOW) == 0
    assert not (tmp_path / "plain" / "app").exists()
    assert "app" not in embedded((tmp_path / "plain" / "index.html").read_text(encoding="utf-8"))

    assert site.build(results, str(tmp_path / "full"), config=write_config(tmp_path), now=NOW) == 0
    assert embedded((tmp_path / "full" / "index.html").read_text(encoding="utf-8"))["app"] == "app/"  # 公开网页上出现入口
    app = (tmp_path / "full" / "app" / "index.html").read_text(encoding="utf-8")
    config = json.loads(re.search(r'<script type="application/json" id="pq-config">(.*?)</script>', app, re.S).group(1))
    assert config == {"url": CONFIG["supabase_url"], "key": CONFIG["supabase_key"], "repo": site.REPO}


def test_app_page_runs_only_its_own_code_and_talks_only_to_the_project():
    html = site.render_app({"url": CONFIG["supabase_url"], "key": CONFIG["supabase_key"]})
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
    scripts = re.findall(r"<script>(.*?)</script>", html, re.S)
    styles = re.findall(r"<style>(.*?)</style>", html, re.S)
    assert len(scripts) == 3 and len(styles) == 1 and html.count("<script") == 4  # 库、共用的结果显示、页面脚本，再加一个放配置的
    assert csp == (
        f"default-src 'none'; script-src {sha256(scripts[0])} {sha256(scripts[1])} {sha256(scripts[2])}; style-src {sha256(styles[0])}; "
        "img-src data:; connect-src https://abcdefghijklmnopqrst.supabase.co; base-uri 'none'; form-action 'none'"
    )
    assert "unsafe" not in csp and "*" not in csp
    assert scripts[0] == site.VENDOR.read_text(encoding="utf-8")
    assert scripts[1] == (site.PAGE / "detail.js").read_text(encoding="utf-8") and scripts[2] == (site.PAGE / "app.js").read_text(encoding="utf-8")
    outside = re.findall(r"""(?:src|href)\s*=\s*["']?((?:https?:)?//[^"' >]*)""", html.split("<script>")[0])
    assert outside == []  # 页面本身不引用任何外部文件
    assert not re.search(r"\sstyle\s*=", html.split("<script>")[0])


API = "https://pq-ready.kindsea-12ab34cd.eastus.azurecontainerapps.io"


def test_the_check_service_is_the_only_other_place_the_app_page_may_talk_to(tmp_path):
    """配置里填了检测服务的地址：页面多放行这一个地址，并把地址交给脚本。没填就和以前一样。"""
    config = site.read_config(write_config(tmp_path, api_url=API + "/"))
    assert config == {"url": CONFIG["supabase_url"], "key": CONFIG["supabase_key"], "api": API}
    html = site.render_app(config)
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
    assert f"connect-src https://abcdefghijklmnopqrst.supabase.co {API};" in csp and "*" not in csp and "unsafe" not in csp
    embedded_config = json.loads(re.search(r'<script type="application/json" id="pq-config">(.*?)</script>', html, re.S).group(1))
    assert embedded_config == {"url": CONFIG["supabase_url"], "key": CONFIG["supabase_key"], "repo": site.REPO, "api": API}

    for nothing in ("", None, "   "):
        plain = site.read_config(write_config(tmp_path, api_url=nothing))
        assert "api" not in plain and API not in site.render_app(plain) and '"api"' not in site.render_app(plain).split("<script>")[0]


@pytest.mark.parametrize("api_url", [
    "http://api.example.org", "api.example.org", "//api.example.org", "https://api.example.org/v1", "https://api.example.org:8443",
    "https://api.example.org?x=1", "https://api.example.org#x", "https://user@api.example.org", "https://localhost", "https://api",
    "https://*.example.org", "https://api.example.org https://evil.example", "https://api.example.org; script-src *",
    "https://API.example.org", "https://api..example.org", "https://-api.example.org", "https://api-.example.org", "https://api_1.example.org",
    "https://api.example.org'", 'https://api.example.org"', "https://api.example.org\nhttps://evil.example", "https://" + "a" * 64 + ".example.org",
    "https://" + ".".join(["a" * 60] * 5) + ".org",  # 每一段都合规，但整个主机名超过了 253 个字符
    5, ["https://api.example.org"],
])
def test_a_service_address_that_could_widen_the_policy_is_refused(tmp_path, api_url):
    with pytest.raises(site.ConfigError, match="api_url"):
        site.read_config(write_config(tmp_path, api_url=api_url))


def test_the_checked_in_config_is_valid_and_public():
    """仓库里那份 site.config.json 要读得进来，而且里面只有可以公开的东西。"""
    root = Path(site.__file__).parent.parent
    config = site.read_config(str(root / site.CONFIG_FILE))
    assert site._key_kind(config["key"]) == "public"
    assert set(json.loads((root / site.CONFIG_FILE).read_text(encoding="utf-8"))) <= {"supabase_url", "supabase_key", "api_url"}
    example = json.loads((root / "site.config.example.json").read_text(encoding="utf-8"))
    assert set(example) == {"supabase_url", "supabase_key", "api_url"} and example["api_url"] == ""


def test_vendored_library_is_pinned(tmp_path, monkeypatch):
    assert hashlib.sha256(site.VENDOR.read_bytes()).hexdigest() == site.VENDOR_SHA256
    assert (site.VENDOR.parent / "supabase-js.LICENSE.txt").read_text(encoding="utf-8").startswith("MIT License")
    changed = tmp_path / site.VENDOR.name
    changed.write_text(site.VENDOR.read_text(encoding="utf-8") + "\n/* 多了一行 */", encoding="utf-8")
    monkeypatch.setattr(site, "VENDOR", changed)
    with pytest.raises(site.ConfigError, match="校验值"):
        site.render_app({"url": CONFIG["supabase_url"], "key": CONFIG["supabase_key"]})


def test_app_files_are_safe_to_assemble():
    js = (site.PAGE / "app.js").read_text(encoding="utf-8")
    css = (site.PAGE / "app.css").read_text(encoding="utf-8")
    html = (site.PAGE / "app.html").read_text(encoding="utf-8")
    vendor = site.VENDOR.read_text(encoding="utf-8")
    for mark in ("__CSP__", "__CSS__", "__VENDOR__", "__DETAIL__", "__JS__", "__DATA__"):
        assert mark not in js and mark not in css and mark not in vendor and html.count(mark) == 1
    assert "</script" not in js.lower() and "</script" not in vendor.lower() and "</style" not in css.lower()
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "setAttribute('style'"):
        assert banned not in js, banned
    assert "service_role" not in js and "sb_secret" not in js


def test_app_texts_exist_in_both_languages():
    js = (site.PAGE / "app.js").read_text(encoding="utf-8")
    zh = js[js.index("  zh: {"):js.index("  en: {")]
    en = js[js.index("  en: {"):js.index("// ---------- 状态")]
    keys = lambda block: re.findall(r"^    (\w+):", block, re.M)
    assert keys(zh) == keys(en) and len(keys(zh)) > 25


def test_page_and_database_agree_on_what_a_domain_is():
    """网页里提前检查域名用的两条规则，要和数据库约束里的一字不差。"""
    js = (site.PAGE / "app.js").read_text(encoding="utf-8")
    sql = (Path(site.__file__).parent.parent / "supabase" / "schema.sql").read_text(encoding="utf-8")
    in_page = re.search(r"const HOST = /(.+)/;", js).group(1), re.search(r"const NOT_PUBLIC = /(.+)/;", js).group(1)
    in_database = re.search(r"host ~ '(.+)'", sql).group(1), re.search(r"host !~ '(.+)'", sql).group(1)
    assert in_page == in_database
    assert in_page == ("^" + guard.HOST + "$", guard.NOT_PUBLIC + "$")  # 检测服务（guard.py）用的也是这两条
    assert "const MAX = 20;" in js and ">= 20 then" in sql


def test_command_line_uses_the_config_in_the_current_folder(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    results = write_csv(tmp_path / "results.csv", [row("a.com")])
    assert main(["site", results, "-o", "first"]) == 0 and not (tmp_path / "first" / "app").exists()
    write_config(tmp_path)
    assert main(["site", results, "-o", "second"]) == 0 and (tmp_path / "second" / "app" / "index.html").exists()
    write_config(tmp_path, name="other.json", supabase_key="sb_secret_abcdefghij1234567890")
    assert main(["site", results, "-o", "third", "--config", "other.json"]) == 1 and not (tmp_path / "third").exists()
    assert main(["site", results, "-o", "fourth", "--config", "missing.json"]) == 1
