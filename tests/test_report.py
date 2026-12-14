"""第 4 周验收：report.py。不联网：用一份手写的小结果文件，检查报告里的数字和图。"""

import csv
import re

import pytest

from pqready import report, scan
from pqready.__main__ import main


def row(host, score="", grade="", **kw):
    base = dict.fromkeys(scan.COLUMNS, "")
    base.update(host=host, score=score, grade=grade, **kw)
    return base


SAMPLE = [
    row("a.example", 95, "A", category="科技", scanned_host="www.a.example", tls13=True, pq_kex=True,
        key_type="EC", key_bits=256, cert_lifetime_days=90, scanned_at="2026-12-09T03:38:00Z"),
    row("b.example", 83, "B", category="科技", tls13=True, pq_kex=True, key_type="RSA", key_bits=2048,
        cert_lifetime_days=199, scanned_at="2026-12-09T03:38:03Z"),
    row("c.example", 45, "C", category="金融", tls13=True, pq_kex=False, key_type="EC", key_bits=256,
        cert_lifetime_days=90, error="后量子握手：超时（10 秒）", scanned_at="2026-12-09T03:38:16Z"),
    row("d.example", 13, "D", category="金融", tls13=False, pq_kex=False, key_type="RSA", key_bits=2048,
        cert_lifetime_days=199, scanned_at="2026-12-09T03:38:19Z"),
    row("gone.example", category="金融", error="连不上：域名解析失败", scanned_at="2026-12-09T03:39:02Z"),
]


def write_results(path, rows, columns=scan.COLUMNS):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return str(path)


def is_png(path):
    return path.read_bytes().startswith(b"\x89PNG\r\n\x1a\n") and path.stat().st_size > 2000


def test_report_numbers_and_charts(tmp_path):
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", SAMPLE), str(out))
    md = (out / "report.md").read_text(encoding="utf-8")

    assert "扫描时间：2026-12-09 03:38 到 03:39（UTC）" in md
    assert "共扫描 5 个网站，4 个测出了结果，1 个没测成。" in md
    assert "**后量子密钥交换**：2 / 4（50%）" in md
    assert "**TLS 1.3**：3 / 4（75%）" in md
    assert "A 1 个，B 1 个，C 1 个，D 1 个；平均 59 分" in md
    assert "最高的是科技（2 / 2），最低的是金融（0 / 2）" in md
    assert "4 张证书的公钥" in md and "椭圆曲线 2 张" in md and "RSA 2 张" in md
    assert "没有后量子签名算法" in md

    assert "| 证书有效期 ≤ 100 天 | 2 / 4 | 50% |" in md
    assert "| 证书密钥达标（EC ≥ 256 位或 RSA ≥ 3072 位） | 2 / 4 | 50% |" in md
    assert "| 科技 | 2 | 89 | 2 / 2 | 2 / 2 |" in md
    assert "| 金融 | 2 | 29 | 1 / 2 | 0 / 2 |" in md

    assert "**最高分 95**：a.example" in md
    assert "**最低分 13**：d.example" in md
    assert "c.example：后量子握手：超时（10 秒）" in md  # 需要复查的
    assert "gone.example：连不上：域名解析失败" in md  # 没测成的
    # 清单里写的 a.example 被带到了 www.a.example：表里两个名字都有
    assert "| a.example → www.a.example | 科技 | 95 | A | ✓ | ✓ | EC 256 | 90 天 |" in md
    assert "| b.example | 科技 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 |" in md

    for name in ("grades.png", "support.png", "categories.png"):
        assert is_png(out / name), name
        assert f"]({name})" in md


def test_no_categories_no_category_section(tmp_path):
    rows = [dict(r, category="") for r in SAMPLE]
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", rows), str(out))
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "## 分类对比" not in md and not (out / "categories.png").exists()
    assert "| b.example | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 |" in md  # 表里也没有分类这一列


def test_charts_from_last_run_are_removed(tmp_path):
    # 同一个输出目录先后生成两份报告：第二份没有分类，上一次的分类图不能留着
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "a.csv", SAMPLE), str(out))
    assert (out / "categories.png").exists()
    report.make_report(write_results(tmp_path / "b.csv", [dict(r, category="") for r in SAMPLE]), str(out))
    assert not (out / "categories.png").exists()
    assert is_png(out / "grades.png") and is_png(out / "support.png")


def test_old_results_file_without_new_columns(tmp_path):
    # 第一轮扫描的结果文件没有 category 和 scanned_at 两列
    old = [c for c in scan.COLUMNS if c not in ("category", "scanned_at")]
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", SAMPLE, old), str(out))
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "扫描时间" not in md and "## 分类对比" not in md
    assert "共扫描 5 个网站，4 个测出了结果，1 个没测成。" in md
    assert is_png(out / "grades.png") and is_png(out / "support.png")


def test_nothing_scored_still_writes_report(tmp_path):
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", [SAMPLE[-1]]), str(out))
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "共扫描 1 个网站，0 个测出了结果，1 个没测成。" in md
    assert "gone.example：连不上：域名解析失败" in md
    assert not (out / "grades.png").exists()


@pytest.mark.parametrize("counts", [{"A": 3}, {"D": 1}], ids=["only_A", "only_D"])
def test_grade_chart_with_empty_grades(tmp_path, counts):
    # 有的等级一个都没有时，图也要能画出来
    rows = [
        row(f"{g.lower()}{i}.example", 95 if g == "A" else 13, g, tls13=True, pq_kex=g == "A",
            key_type="EC", key_bits=256, cert_lifetime_days=90)
        for g, n in counts.items() for i in range(n)
    ]
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", rows), str(out))
    assert is_png(out / "grades.png") and is_png(out / "support.png")


# ---------- 平台、握手细节、证书 ----------

def site(host, cdn, tls13=True, pq=True, group="X25519MLKEM768", sig="ecdsa_secp256r1_sha256", days=90, **kw):
    points = (50 if pq else 0) + (20 if tls13 else 0) + 25
    grade = "A" if points >= 85 else "B" if points >= 65 else "C" if points >= 40 else "D"
    base = dict(category="科技", cdn=cdn, tls13=tls13, pq_kex=pq, default_group=group if tls13 else "", sig_alg=sig if tls13 else "",
                key_type="EC", key_bits=256, cert_lifetime_days=days, scanned_at="2026-12-11T05:00:00Z")
    base.update(kw)
    return row(host, points, grade, **base)


DETAILED = [
    site("a1.example", "Akamai"), site("a2.example", "Akamai"), site("a3.example", "Akamai"),
    site("a4.example", "Akamai", tls13=False, pq=False, days=199, key_type="RSA", key_bits=2048),
    site("c1.example", "Cloudflare"), site("c2.example", "Cloudflare"), site("c3.example", "Cloudflare", days=30),
    site("w1.example", "Wangsu", pq=False, group="X25519", sig="rsa_pss_rsae_sha256", days=365),
    site("w2.example", "Wangsu", pq=False, group="X25519", sig="rsa_pss_rsae_sha256", days=397),
    site("w3.example", "Wangsu", pq=False, group="P-256", sig="rsa_pss_rsae_sha256", days=199),
    site("n1.example", "Netlify"),  # 只有一个网站的平台：并进“其他平台”
    site("late.example", "", group="X25519"),  # 支持后量子，但默认握手选了传统组
    site("old.example", "", tls13=False, pq=False, pq_hello="stalled", days=199),
]
DETAILED[4]["ip_skipped"] = "192.0.2.1 192.0.2.2"  # c1.example：前两个地址握手没回应，测的是第三个


def test_platform_section(tmp_path):
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", DETAILED), str(out))
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "## CDN 和托管平台" in md and is_png(out / "platforms.png") and "](platforms.png)" in md
    # 按网站数从多到少；网站少的并成一行；没认出来的放最后
    table = [line for line in md.splitlines() if line.startswith(("| Akamai", "| Cloudflare", "| Wangsu", "| 其他平台", "| 没认出来"))]
    assert table == [
        "| Akamai | 4 | 3 / 4 | 3 / 4 |",
        "| Cloudflare | 3 | 3 / 3 | 3 / 3 |",
        "| Wangsu | 3 | 3 / 3 | 0 / 3 |",
        "| 其他平台 | 1 | 1 / 1 | 1 / 1 |",
        "| 没认出来 | 2 | 1 / 2 | 1 / 2 |",
    ]
    assert "**CDN 和托管平台**：11 / 13 个网站认出了平台。网站最多的几家，后量子支持数是 Akamai 3 / 4、Cloudflare 3 / 3、Wangsu 0 / 3。" in md
    assert "全部支持后量子" not in md  # Wangsu 上有 TLS 1.3 却没有后量子，这句话就不能说
    assert "| a1.example | 科技 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Akamai |" in md  # 明细表多了平台一列


def test_platform_sentence_when_pq_comes_with_tls13(tmp_path):
    rows = [r for r in DETAILED if r["cdn"] in ("Akamai", "Cloudflare")]
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", rows), str(out))
    assert "这几家上开了 TLS 1.3 的网站全部支持后量子。" in (out / "report.md").read_text(encoding="utf-8")


def test_handshake_and_certificate_sections(tmp_path):
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", DETAILED), str(out))
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "**默认握手**：不特意只给后量子组、像浏览器那样握手时，7 / 13（54%）协商出的就是后量子混合组。" in md
    assert "| X25519MLKEM768 | 后量子混合 | 7 |" in md and "| X25519 | 传统 | 3 |" in md and "| P-256 | 传统 | 1 |" in md
    assert "有 1 个网站支持后量子混合组，但默认握手时选的是传统组：late.example。" in md
    assert "| ecdsa_secp256r1_sha256 | 8 |" in md and "| rsa_pss_rsae_sha256 | 3 |" in md
    assert "没有一个用后量子签名" in md
    assert "**不兼容**：1 个网站对带后量子密钥的 ClientHello 不回应，只带传统组的才有回应：old.example。" in md
    assert "只带传统组的才有回应的网站（1 个）：old.example。" in md
    assert "有地址握手没回应的网站（1 个）：c1.example。" in md
    # 证书有效期分组：30 天 1 张，90 天 7 张，199 天 3 张，365 和 397 天各 1 张
    for line in ("| ≤ 47 | 1 |", "| 48–100 | 7 |", "| 101–200 | 3 |", "| 201–398 | 2 |", "| > 398 | 0 |", "| EC 256 | 12 |", "| RSA 2048 | 1 |"):
        assert line in md, line
    assert is_png(out / "lifetimes.png")


def test_pq_signature_is_noticed(tmp_path):
    rows = [site("pq.example", "", sig="mldsa65")]
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", rows), str(out))
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "| mldsa65 | 1 |" in md and "没有一个用后量子签名" not in md


# ---------- 英文版 ----------

def test_english_report(tmp_path):
    out = tmp_path / "reports"
    rows = DETAILED + [SAMPLE[2], SAMPLE[-1]]  # 再加一个需要复查的、一个没测成的
    report.make_report(write_results(tmp_path / "results.csv", rows), str(out), lang="en")
    md = (out / "report.en.md").read_text(encoding="utf-8")
    assert not (out / "report.md").exists()  # 英文版不动中文版的文件
    assert "15 sites scanned: 14 measured, 1 not measured." in md
    assert "**Post-quantum key exchange**: 8 / 14 (57%)" in md
    assert "most common in Tech (8 / 13) and least common in Finance (0 / 1)" in md  # 分类名换成了英文
    assert "| Akamai | 4 | 3 / 4 | 3 / 4 |" in md and "| Other platforms | 1 | 1 / 1 | 1 / 1 |" in md and "| Not recognized | 3 |" in md
    assert "| X25519MLKEM768 | post-quantum hybrid | 7 |" in md
    assert "No site uses a post-quantum signature." in md
    assert "Sites with an address that did not answer the handshake (1): c1.example." in md
    assert "| a1.example | Tech | 95 | A | ✓ | ✓ | EC 256 | 90 days | Akamai |" in md
    # 结果文件里的 error 是中文，英文报告里换成英文
    assert "c.example: post-quantum handshake: timed out (10 s)" in md
    assert "gone.example: could not connect: DNS lookup failed" in md
    assert not re.search(r"[\u4e00-\u9fff]", md), "英文报告里不该有中文"
    for name in ("grades", "support", "categories", "platforms", "lifetimes"):
        assert is_png(out / f"{name}.en.png"), name
        assert f"]({name}.en.png)" in md


# ---------- 趋势 ----------

def snapshot(folder, day, pq_sites):
    rows = [site(f"s{i}.example", "", pq=i < pq_sites, group="X25519MLKEM768" if i < pq_sites else "X25519") for i in range(10)]
    write_results(folder / f"{day}.csv", rows)


def test_trend_from_history(tmp_path):
    history = tmp_path / "history"
    history.mkdir()
    snapshot(history, "2026-12-11", 4)
    snapshot(history, "2026-12-18", 5)
    snapshot(history, "2027-01-08", 7)
    (history / "notes.txt").write_text("不是结果文件", encoding="utf-8")
    (history / "latest.csv").write_text("也不是按日期命名的", encoding="utf-8")
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", SAMPLE), str(out), history=str(history))
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "## 趋势" in md and is_png(out / "trend.png") and "](trend.png)" in md
    assert "| 2026-12-11 | 10 | 10 / 10（100%） | 4 / 10（40%） | 65 |" in md
    assert "| 2027-01-08 | 10 | 10 / 10（100%） | 7 / 10（70%） | 80 |" in md
    assert md.index("| 2026-12-11 |") < md.index("| 2026-12-18 |") < md.index("| 2027-01-08 |")


def test_one_snapshot_is_not_a_trend(tmp_path):
    history = tmp_path / "history"
    history.mkdir()
    snapshot(history, "2026-12-11", 4)
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", SAMPLE), str(out), history=str(history))
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "历史目录里只有一次扫描，还画不出趋势。" in md and "| 2026-12-11 | 10 |" in md
    assert not (out / "trend.png").exists()


def test_no_history_no_trend_section(tmp_path):
    out = tmp_path / "reports"
    report.make_report(write_results(tmp_path / "results.csv", SAMPLE), str(out), history=str(tmp_path / "missing"))
    assert "## 趋势" not in (out / "report.md").read_text(encoding="utf-8")


def test_command_line_language_and_history(tmp_path, capsys):
    history = tmp_path / "history"
    history.mkdir()
    snapshot(history, "2026-12-11", 4)
    snapshot(history, "2026-12-18", 5)
    out = tmp_path / "reports"
    args = ["report", write_results(tmp_path / "results.csv", DETAILED), "-o", str(out), "--lang", "en", "--history", str(history)]
    assert main(args) == 0
    assert "Report written" in capsys.readouterr().out
    assert "## Trend" in (out / "report.en.md").read_text(encoding="utf-8") and is_png(out / "trend.en.png")


def test_command_line(tmp_path, capsys):
    out = tmp_path / "reports"
    assert main(["report", write_results(tmp_path / "results.csv", SAMPLE), "-o", str(out)]) == 0
    assert (out / "report.md").exists()
    assert "报告写好了" in capsys.readouterr().out
