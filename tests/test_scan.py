"""验收：scan.py。

前面的测试不联网：用假的访问结果、握手结果和证书，只测 scan.py 自己的逻辑。
最后几条连本地测试服务器（要先另开终端跑 bash tests/local_servers.sh），没开会被跳过。
"""

import csv
import re
import socket
from datetime import datetime, timedelta, timezone

import pytest

from pqready import cert, probe, scan, web
from pqready.__main__ import main
from pqready.cert import CertInfo
from pqready.probe import HandshakeResult
from pqready.web import Visit

OK = HandshakeResult(True, group="X25519MLKEM768", sig="ecdsa_secp256r1_sha256")
CLASSIC_OK = HandshakeResult(True, group="X25519", sig="rsa_pss_rsae_sha256")
# 握手失败的几种方式（见 probe.HandshakeResult.failure）
REFUSED = HandshakeResult(False, "…ssl/tls alert handshake failure…SSL alert number 40", "alert", alert=40)
NO_TLS13 = HandshakeResult(False, "…tlsv1 alert protocol version…SSL alert number 70", "alert", alert=70)
CLOSED = HandshakeResult(False, "服务器没握手就关闭了连接（close_notify）", "closed")
TIMEOUT = HandshakeResult(False, "超时（10 秒）", "timeout")
RESET = HandshakeResult(False, "连接被对方重置", "reset")


def make_info(days=84, key_type="EC", bits=256, curve="secp256r1"):
    """一张 10 天前签发、总有效期 days 天的证书。"""
    start = datetime.now(timezone.utc) - timedelta(days=10)
    return CertInfo(key_type, bits, curve, start, start + timedelta(days=days, seconds=-1), "CN=Test CA")


def site(host="example.com", **kw):
    """一次成功的访问：拿到了两张证书（网站自己的 + 上一级的）。"""
    base = dict(tls_version="TLSv1.3", chain=[b"leaf", b"ca"], headers={"server": "nginx"}, cname=host, status=200)
    base.update(kw)
    return Visit(host=host, **base)


def install(monkeypatch, visit, tls13, pq, info=None, *, classic=None, addresses=None):
    """换上假的检测函数，返回调用记录。visit、tls13、pq、classic 可以是一个结果，也可以是依次返回的列表。

    addresses 给一个列表，就把每次握手被要求连的地址记进去（没指定地址记 None）。
    """
    calls = []
    visits = list(visit) if isinstance(visit, list) else None
    monkeypatch.setattr(scan, "RETRY_WAIT", 0)

    def answers(name, value):
        queue = list(value) if isinstance(value, list) else None

        def check(host, port=443, address=None):
            calls.append((name, host, port))
            if addresses is not None:
                addresses.append(address)
            return queue.pop(0) if queue is not None else value

        return check

    def fake_visit(host, port=443, timeout=10.0):
        calls.append(("visit", host, port))
        return visits.pop(0) if visits is not None else visit

    monkeypatch.setattr(web, "visit", fake_visit)
    monkeypatch.setattr(cert, "parse_der", lambda der: info)
    monkeypatch.setattr(probe, "supports_tls13", answers("tls13", tls13))
    monkeypatch.setattr(probe, "supports_tls13_classic", answers("classic", classic))
    monkeypatch.setattr(probe, "supports_pq_kex", answers("pq", pq))
    return calls


def steps(calls):
    return [name for name, _, _ in calls]


# ---------- read_targets ----------

def test_read_targets(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text(
        "# 注释\n\n[科技]\nGoogle.com\n  github.com   # 行尾注释\n"
        "[金融]\nhttps://www.chase.com/personal\ngoogle.com\nlocalhost:8443\n",
        encoding="utf-8",
    )
    assert scan.read_targets(str(f)) == ["google.com", "github.com", "www.chase.com", "localhost:8443"]


def test_read_targets_rejects_bad_line(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("google.com\nnot a domain\n", encoding="utf-8")
    with pytest.raises(ValueError, match="第 2 行"):
        scan.read_targets(str(f))


# ---------- scan_one：不联网 ----------

def test_pq_site(monkeypatch):
    visit = site(headers={"cf-ray": "abc-EWR", "server": "cloudflare"})
    calls = install(monkeypatch, visit, OK, OK, make_info(days=84))
    row = scan.scan_one("example.com")
    assert list(row) == scan.COLUMNS
    assert steps(calls) == ["visit", "tls13", "pq"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", row.pop("scanned_at"))
    assert row == {
        "host": "example.com", "category": "", "scanned_host": "example.com", "ip": "", "ip_skipped": "",
        "redirect": "", "http_status": 200,
        "cdn": "Cloudflare", "cname": "", "server": "cloudflare", "via": "",
        "tls13": True, "tls_version": "TLSv1.3", "pq_kex": True, "pq_group": "X25519MLKEM768",
        "default_group": "X25519MLKEM768", "sig_alg": "ecdsa_secp256r1_sha256", "pq_hello": "",
        "key_type": "EC", "key_bits": 256, "curve": "secp256r1",
        "cert_lifetime_days": 84, "days_left": 73, "issuer": "CN=Test CA", "chain": "EC 256 / EC 256",
        "score": 95, "grade": "A", "tls13_how": "ok", "pq_how": "ok", "error": "",
    }


def test_main_site_is_scanned_instead_of_root_domain(monkeypatch):
    # 清单里写 stanford.edu，访问时被带到 www.stanford.edu：握手测的是后者，两个名字都记下来
    calls = install(monkeypatch, site("www.stanford.edu"), OK, OK, make_info())
    row = scan.scan_one("stanford.edu")
    assert (row["host"], row["scanned_host"]) == ("stanford.edu", "www.stanford.edu")
    assert calls == [("visit", "stanford.edu", 443), ("tls13", "www.stanford.edu", 443), ("pq", "www.stanford.edu", 443)]


def test_cdn_evidence_is_recorded(monkeypatch):
    # 认 CDN 的依据原样记下来：DNS 别名、Server、Via（太长的截短）
    visit = site("www.example.edu", cname="e1234.dscb.akamaiedge.net", headers={"server": "nginx", "via": "1.1 " + "v" * 200})
    install(monkeypatch, visit, OK, OK, make_info())
    row = scan.scan_one("example.edu")
    assert (row["cdn"], row["cname"], row["server"]) == ("Akamai", "e1234.dscb.akamaiedge.net", "nginx")
    assert row["via"].startswith("1.1 vvv") and len(row["via"]) == 80


def test_every_handshake_goes_to_the_address_the_visit_used(monkeypatch):
    # 一个域名常有好几个地址：访问首页时握上手的是哪个，后面的握手就都连哪个，测的始终是同一台服务器。
    # 默认握手通、只给后量子组超时两次、对照握手仍然通：一共四次握手，都连同一个地址
    addresses = []
    visit = site("multi.example", address="192.0.2.3", skipped=["192.0.2.1", "192.0.2.2"])
    calls = install(monkeypatch, visit, CLASSIC_OK, TIMEOUT, make_info(), addresses=addresses)
    row = scan.scan_one("multi.example")
    assert steps(calls) == ["visit", "tls13", "pq", "pq", "tls13"]
    assert addresses == ["192.0.2.3"] * 4
    assert (row["ip"], row["ip_skipped"], row["error"]) == ("192.0.2.3", "192.0.2.1 192.0.2.2", "")
    assert "跳过了 2 个握手没回应的地址" in scan._summary(row)


def test_without_an_address_the_handshakes_use_the_name(monkeypatch):
    addresses = []
    install(monkeypatch, site(), OK, OK, make_info(), addresses=addresses)
    row = scan.scan_one("example.com")
    assert addresses == [None, None] and (row["ip"], row["ip_skipped"]) == ("", "")
    assert "跳过" not in scan._summary(row)


def test_port_is_kept(monkeypatch):
    calls = install(monkeypatch, site("localhost:8443"), OK, OK, make_info())
    row = scan.scan_one("localhost", 8443)
    assert (row["host"], row["scanned_host"]) == ("localhost:8443", "localhost:8443")
    assert calls[1:] == [("tls13", "localhost", 8443), ("pq", "localhost", 8443)]


@pytest.mark.parametrize("pq, how", [(REFUSED, "alert 40"), (CLOSED, "closed")], ids=["alert", "closed"])
def test_clear_refusal_is_not_an_error(monkeypatch, pq, how):
    # TLS 1.3 握手成功，只给后量子组时服务器回 alert 或直接关连接：明确不支持，不算出错
    calls = install(monkeypatch, site(), OK, pq, make_info(days=90))
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "pq"]  # 明确的拒绝不用重试
    assert (row["tls13"], row["pq_kex"], row["pq_how"], row["pq_group"]) == (True, False, how, "")
    assert (row["score"], row["grade"], row["error"]) == (45, "C", "")


@pytest.mark.parametrize("pq, how", [(RESET, "reset"), (TIMEOUT, "timeout")], ids=["reset", "timeout"])
def test_reset_is_a_refusal_when_the_control_handshake_still_works(monkeypatch, pq, how):
    # 实测：outlook.live.com 默认握手成功，只给后量子组时两次都被重置。
    # 再做一次默认握手对照，还是通的：不是网络问题，是对方不接受，算明确不支持
    calls = install(monkeypatch, site(), OK, pq, make_info(days=90))
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "pq", "pq", "tls13"]
    assert (row["pq_kex"], row["pq_how"], row["score"], row["error"]) == (False, how, 45, "")


def test_reset_is_not_measured_when_the_control_handshake_fails_too(monkeypatch):
    # 对照握手也不通了：是网络或限流的问题，后量子这一项没测成，记下来待复查
    calls = install(monkeypatch, site(), [OK, TIMEOUT], RESET, make_info(days=90))
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "pq", "pq", "tls13"]
    assert (row["tls13"], row["pq_kex"], row["pq_how"], row["score"]) == (True, False, "reset", 45)
    assert row["error"] == "后量子握手：连接被对方重置"


def test_pq_retry_can_succeed(monkeypatch):
    calls = install(monkeypatch, site(), OK, [TIMEOUT, OK], make_info(days=90))
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "pq", "pq"]
    assert (row["pq_kex"], row["pq_how"], row["score"], row["error"]) == (True, "ok", 95, "")


def test_no_tls13_skips_the_other_handshakes(monkeypatch):
    info = make_info(days=199, key_type="RSA", bits=2048, curve=None)
    calls = install(monkeypatch, site(tls_version="TLSv1.2"), NO_TLS13, OK, info)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13"]
    assert (row["tls13"], row["tls13_how"], row["tls_version"]) == (False, "alert 70", "TLSv1.2")
    assert (row["pq_kex"], row["pq_how"], row["default_group"], row["sig_alg"]) == (False, "", "", "")
    assert (row["curve"], row["score"], row["grade"], row["error"]) == ("", 13, "D", "")


def test_server_that_ignores_a_hello_with_a_pq_key(monkeypatch):
    # 设想的情况（269 个网站的扫描里还没遇到过）：服务器对带后量子密钥的 ClientHello 不回应
    # （访问首页和 OpenSSL 默认握手都超时），换成只带传统组的小 ClientHello 立刻有答复。
    # 这不是没测成，是一个发现：记在 pq_hello 里
    visit = site(tls_version="TLSv1.2", small_hello=True)
    calls = install(monkeypatch, visit, TIMEOUT, OK, make_info(days=199, key_type="RSA", bits=2048, curve=None), classic=NO_TLS13)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "classic"]
    assert (row["tls13"], row["tls13_how"], row["pq_kex"], row["pq_hello"]) == (False, "alert 70", False, "stalled")
    assert (row["score"], row["error"]) == (13, "")


def test_stalled_server_with_tls13_has_no_pq(monkeypatch):
    # 小 ClientHello 能握成 TLS 1.3，带后量子密钥的一律没回应：后量子就是用不了，不用再做对照
    calls = install(monkeypatch, site(small_hello=True), TIMEOUT, TIMEOUT, make_info(days=90), classic=CLASSIC_OK)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "classic", "pq", "pq"]
    assert (row["tls13"], row["tls13_how"], row["default_group"], row["sig_alg"]) == (True, "ok", "", "rsa_pss_rsae_sha256")
    assert (row["pq_kex"], row["pq_how"], row["pq_hello"], row["score"], row["error"]) == (False, "timeout", "stalled", 45, "")


def test_one_timeout_is_not_a_stall(monkeypatch):
    # 访问首页时带后量子密钥的 ClientHello 是握成了的，OpenSSL 那次超时多半只是网络抖动：不记 stalled
    calls = install(monkeypatch, site(), TIMEOUT, REFUSED, make_info(days=90), classic=CLASSIC_OK)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "classic", "pq"]
    assert (row["tls13"], row["tls13_how"], row["pq_kex"], row["pq_hello"]) == (True, "ok", False, "")
    assert (row["score"], row["error"]) == (45, "")


def test_classic_handshake_settles_no_tls13(monkeypatch):
    # 默认握手被直接关连接（说不清原因），只给传统组时服务器明确回了“协议版本不支持”：就是不支持 TLS 1.3
    calls = install(monkeypatch, site(tls_version="TLSv1.2"), CLOSED, OK, make_info(days=90), classic=NO_TLS13)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "classic"]
    assert (row["tls13"], row["tls13_how"], row["score"], row["error"]) == (False, "alert 70", 25, "")


def test_older_version_on_the_visit_settles_no_tls13(monkeypatch):
    # 实测：uci.edu 遇到只肯用 TLS 1.3 的握手就直接关连接，不回 alert。
    # 但访问首页时 TLS 1.3 也在候选里，它选的是 1.2：这就足够说明它不支持 1.3，不算没测成
    calls = install(monkeypatch, site(tls_version="TLSv1.2"), CLOSED, OK, make_info(days=90), classic=CLOSED)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "classic"]
    assert (row["tls13"], row["tls13_how"], row["pq_hello"], row["score"], row["error"]) == (False, "closed", "", 25, "")


def test_visit_is_second_evidence_of_tls13(monkeypatch):
    # OpenSSL 的握手都没成，但访问首页时协商出的就是 TLS 1.3：按支持算，后量子照样去测，两件事都记进 error
    calls = install(monkeypatch, site(), TIMEOUT, TIMEOUT, make_info(days=90), classic=TIMEOUT)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "classic", "pq", "pq"]
    assert (row["tls13"], row["tls13_how"], row["tls_version"]) == (True, "timeout", "TLSv1.3")
    assert (row["pq_kex"], row["pq_how"], row["score"], row["grade"]) == (False, "timeout", 45, "C")
    assert row["error"] == (
        "OpenSSL 的握手没成功（超时（10 秒）），但访问首页时用的就是 TLS 1.3，按支持算；后量子握手：超时（10 秒）"
    )


def test_closed_only_means_no_pq_after_an_openssl_handshake(monkeypatch):
    # “直接关连接”只有在 OpenSSL 刚握手成功之后才算明确不支持。OpenSSL 一次都没握成时，它说明不了什么
    install(monkeypatch, site(), CLOSED, CLOSED, make_info(days=90), classic=CLOSED)
    row = scan.scan_one("example.com")
    assert (row["tls13"], row["pq_kex"], row["pq_how"]) == (True, False, "closed")
    assert row["error"].endswith("；后量子握手：服务器没握手就关闭了连接（close_notify）")


def test_visit_tls13_can_still_find_pq(monkeypatch):
    calls = install(monkeypatch, site(), TIMEOUT, OK, make_info(days=90), classic=TIMEOUT)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "tls13", "classic", "pq"]
    assert (row["tls13"], row["pq_kex"], row["pq_group"], row["score"]) == (True, True, "X25519MLKEM768", 95)


def test_cert_failure_still_scores_handshake(monkeypatch):
    visit = Visit(host="example.com", error="UNSUPPORTED_PROTOCOL")  # TCP 连上了，Python 这边 TLS 没握成
    install(monkeypatch, visit, OK, OK)
    row = scan.scan_one("example.com")
    assert (row["tls13"], row["pq_kex"], row["key_type"], row["chain"]) == (True, True, "", "")
    assert (row["score"], row["grade"], row["error"]) == (70, "B", "证书：UNSUPPORTED_PROTOCOL")


@pytest.mark.parametrize("reason", ["域名解析失败", "超时", "拒绝连接"])
def test_unreachable_host_gets_no_score(monkeypatch, reason):
    calls = install(monkeypatch, Visit(host="example.com", error=reason, unreachable=True), OK, OK)
    row = scan.scan_one("example.com")
    assert steps(calls) == ["visit", "visit"]  # 连不上：再试一次，还不行就不再握手
    assert (row["tls13"], row["score"], row["grade"], row["scanned_host"]) == ("", "", "", "")
    assert row["error"] == f"连不上：{reason}"


def test_unreachable_once_is_retried(monkeypatch):
    # 实测：www.berkeley.edu 有一次域名解析失败，下一次就好了
    down = Visit(host="www.berkeley.edu", error="域名解析失败", unreachable=True)
    calls = install(monkeypatch, [down, site("www.berkeley.edu")], OK, OK, make_info())
    row = scan.scan_one("www.berkeley.edu")
    assert steps(calls) == ["visit", "visit", "tls13", "pq"]
    assert (row["scanned_host"], row["pq_kex"], row["score"], row["error"]) == ("www.berkeley.edu", True, 95, "")


def test_http_status_is_recorded(monkeypatch):
    install(monkeypatch, site(status=403), OK, OK, make_info())
    assert scan.scan_one("example.com")["http_status"] == 403


def test_redirect_to_another_host_is_recorded(monkeypatch):
    # 首页想把人带去别的主机名：不跟，测的还是清单里写的这个，那个名字记在 redirect 列
    install(monkeypatch, site("weibo.com", tls_version="TLSv1.2", redirect="passport.weibo.com"), NO_TLS13, OK, make_info(days=199, key_type="RSA", bits=2048, curve=None))
    row = scan.scan_one("weibo.com")
    assert (row["scanned_host"], row["redirect"], row["tls13"], row["score"]) == ("weibo.com", "passport.weibo.com", False, 13)


def test_nothing_worked_gets_no_score(monkeypatch):
    install(monkeypatch, Visit(host="example.com", error="握手失败"), TIMEOUT, OK, classic=TIMEOUT)
    row = scan.scan_one("example.com")
    assert row["score"] == ""
    assert row["error"] == "证书：握手失败；TLS 1.3 握手：超时（10 秒）"


def test_server_that_only_refuses_scores_zero(monkeypatch):
    # 取不到证书，但服务器明确拒绝了 TLS 1.3：连得上，照常打分（0 分），证书的问题记进 error
    install(monkeypatch, Visit(host="example.com", error="握手失败"), NO_TLS13, OK)
    row = scan.scan_one("example.com")
    assert (row["tls13"], row["pq_kex"], row["score"], row["grade"]) == (False, False, 0, "D")
    assert row["error"] == "证书：握手失败"


# ---------- scan_file：不联网 ----------

def test_history_copy(tmp_path, monkeypatch):
    # 给了历史目录：扫完后留一份按当天日期（UTC）命名的副本，内容和结果文件一样
    install(monkeypatch, site(), OK, OK, make_info())
    monkeypatch.setattr(probe, "pq_groups", lambda: ("X25519MLKEM768",))
    monkeypatch.setattr(scan.time, "sleep", lambda seconds: None)
    targets = tmp_path / "targets.txt"
    targets.write_text("a.example\nb.example\n", encoding="utf-8")
    out, history = tmp_path / "results.csv", tmp_path / "history"
    scan.scan_file(str(targets), str(out), history=str(history))
    copy = history / f"{datetime.now(timezone.utc):%Y-%m-%d}.csv"
    assert copy.read_bytes() == out.read_bytes() and len(list(history.iterdir())) == 1

def fake_row(host, **kw):
    row = dict.fromkeys(scan.COLUMNS, "")
    row.update(host=host, scanned_host=host, tls13=True, pq_kex=False, key_type="EC", key_bits=256,
               cert_lifetime_days=90, score=45, grade="C")
    row.update(kw)
    return row


@pytest.fixture
def offline(monkeypatch):
    """不找 OpenSSL、不真的等待；返回记录下来的 sleep 秒数。"""
    sleeps = []
    monkeypatch.setattr(probe, "pq_groups", lambda: ("X25519MLKEM768",))
    monkeypatch.setattr(scan.time, "sleep", sleeps.append)
    return sleeps


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_scan_file_writes_every_row_and_keeps_going(monkeypatch, tmp_path, offline, capsys):
    targets = tmp_path / "t.txt"
    targets.write_text("a.com\n[金融]\nboom.com\nlocalhost:8443\n", encoding="utf-8")
    seen = []

    def fake_scan_one(host, port=443):
        seen.append((host, port))
        if host == "boom.com":
            raise RuntimeError("炸了")
        if host == "a.com":
            return fake_row("a.com", scanned_host="www.a.com")
        return fake_row(f"{host}:{port}")

    monkeypatch.setattr(scan, "scan_one", fake_scan_one)
    out = tmp_path / "results.csv"
    scan.scan_file(str(targets), str(out), delay=0)

    assert seen == [("a.com", 443), ("boom.com", 443), ("localhost", 8443)]
    rows = read_csv(out)
    assert list(rows[0]) == scan.COLUMNS
    assert [(r["host"], r["category"]) for r in rows] == [("a.com", ""), ("boom.com", "金融"), ("localhost:8443", "金融")]
    assert rows[1]["score"] == "" and "炸了" in rows[1]["error"]  # 出错的也有一行，原因写明
    assert offline == [1.0, 1.0]  # 3 个域名之间等 2 次；delay=0 也至少 1 秒
    printed = capsys.readouterr().out
    assert "→ www.a.com" in printed  # 实际测的主机和清单里写的不一样时，进度里会标出来
    assert "扫完 3 个，1 个没测成" in printed


def test_scan_file_checks_openssl_before_scanning(monkeypatch, tmp_path, offline):
    def no_openssl():
        raise RuntimeError("需要 OpenSSL 3.5 以上")

    monkeypatch.setattr(probe, "pq_groups", no_openssl)
    monkeypatch.setattr(scan, "scan_one", lambda host, port=443: pytest.fail("不该开始扫描"))
    targets = tmp_path / "t.txt"
    targets.write_text("a.com\n", encoding="utf-8")
    out = tmp_path / "results.csv"
    with pytest.raises(RuntimeError):
        scan.scan_file(str(targets), str(out))
    assert not out.exists()


def test_command_line(monkeypatch, tmp_path, offline):
    monkeypatch.setattr(scan, "scan_one", lambda host, port=443: fake_row(host))
    targets = tmp_path / "t.txt"
    targets.write_text("a.com\nb.com\n", encoding="utf-8")
    out = tmp_path / "results.csv"
    assert main(["scan", str(targets), "-o", str(out)]) == 0
    assert [r["host"] for r in read_csv(out)] == ["a.com", "b.com"]


# ---------- 真的连一下：关着的端口、本地测试服务器 ----------

def test_closed_port_is_recorded():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    row = scan.scan_one("localhost", port)
    assert row["score"] == ""
    assert row["error"] == "连不上：拒绝连接"


def _port_open(port):
    try:
        with socket.create_connection(("localhost", port), timeout=1):
            return True
    except OSError:
        return False


needs_servers = pytest.mark.skipif(
    not all(_port_open(p) for p in (8443, 8444, 8445)),
    reason="本地测试服务器没开：另开终端跑 bash tests/local_servers.sh",
)
needs_8446 = pytest.mark.skipif(
    not _port_open(8446),
    reason="8446 测试服务器没开：重新跑一次 bash tests/local_servers.sh（旧版脚本没有这台）",
)

# 测试证书是 P-256、30 天：证书两项共 30 分
LOCAL = [
    # 端口, TLS 1.3, 后量子, 总分, 等级, tls13_how, pq_how, Python 连上的协议版本
    (8443, True, True, 100, "A", "ok", "ok", "TLSv1.3"),
    (8444, True, False, 50, "C", "ok", "alert 40", "TLSv1.3"),
    (8445, False, False, 30, "D", "alert 70", "", "TLSv1.2"),
]


@needs_servers
@pytest.mark.parametrize("port, tls13, pq, total, grade, tls13_how, pq_how, version", LOCAL)
def test_scan_one_local_servers(port, tls13, pq, total, grade, tls13_how, pq_how, version):
    row = scan.scan_one("localhost", port)
    assert (row["tls13"], row["pq_kex"], row["score"], row["grade"]) == (tls13, pq, total, grade)
    assert (row["tls13_how"], row["pq_how"], row["tls_version"]) == (tls13_how, pq_how, version)
    assert (row["scanned_host"], row["cdn"]) == (f"localhost:{port}", "")
    assert (row["key_type"], row["key_bits"], row["cert_lifetime_days"], row["chain"]) == ("EC", 256, 30, "EC 256")
    assert row["error"] == ""


@needs_servers
def test_groups_and_signature_local_servers():
    row = scan.scan_one("localhost", 8443)
    assert (row["pq_group"], row["default_group"], row["sig_alg"]) == ("X25519MLKEM768", "X25519MLKEM768", "ecdsa_secp256r1_sha256")
    row = scan.scan_one("localhost", 8444)  # 没有后量子组：默认握手协商出的是传统的 X25519
    assert (row["pq_group"], row["default_group"]) == ("", "X25519")


@needs_8446
def test_another_hybrid_group_counts_as_pq():
    row = scan.scan_one("localhost", 8446)
    assert (row["pq_kex"], row["pq_group"], row["score"], row["grade"]) == (True, "SecP256r1MLKEM768", 100, "A")
    assert row["default_group"] == "X25519"  # 默认的 ClientHello 里没有这个混合组，所以默认握手走的是传统组


@needs_servers
def test_scan_file_local_servers(tmp_path):
    targets = tmp_path / "local.txt"
    targets.write_text("[本地]\nlocalhost:8443\nlocalhost:8444\nlocalhost:8445\n", encoding="utf-8")
    out = tmp_path / "results.csv"
    scan.scan_file(str(targets), str(out))
    rows = read_csv(out)
    assert [(r["host"], r["category"], r["score"], r["grade"]) for r in rows] == [
        ("localhost:8443", "本地", "100", "A"),
        ("localhost:8444", "本地", "50", "C"),
        ("localhost:8445", "本地", "30", "D"),
    ]
