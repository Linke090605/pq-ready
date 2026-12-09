"""第 4 周验收：report.py。不联网：用一份手写的小结果文件，检查报告里的数字和图。"""

import csv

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


def test_command_line(tmp_path, capsys):
    out = tmp_path / "reports"
    assert main(["report", write_results(tmp_path / "results.csv", SAMPLE), "-o", str(out)]) == 0
    assert (out / "report.md").exists()
    assert "报告写好了" in capsys.readouterr().out
