"""验收：doctor.py（自检命令）。

连本地服务器的那一条要先另开一个终端跑：bash tests/local_servers.sh，没开就跳过。
"""

import socket

import pytest

from pqready import doctor, probe, web
from pqready.probe import HandshakeResult


def _port_open(port):
    try:
        with socket.create_connection(("localhost", port), timeout=1):
            return True
    except OSError:
        return False


needs_servers = pytest.mark.skipif(not _port_open(8445), reason="本地测试服务器没开：另开终端跑 bash tests/local_servers.sh")

NO_TLS13 = HandshakeResult(False, "服务器回了 TLS alert 70（协议版本不支持）", "alert", alert=70)
TIMEOUT = HandshakeResult(False, "超时（10 秒）", "timeout")
TLS12_OUTPUT = "$ openssl s_client ...\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nProtocol: TLSv1.2\n"
STALL = web.NoAnswer(1, "TLS 握手没完成：超时")


def fake_handshakes(monkeypatch, dead=()):
    """不真的握手：连 dead 里的地址一律超时；强制 TLS 1.3 的都被拒，其余的握成 TLS 1.2。

    返回记录每次用的 (组, 版本, 地址) 的列表。
    """
    calls = []

    def raw(host, port=443, *, groups=None, timeout=10.0, version="1.3", address=None):
        calls.append((groups, version, address))
        if address in dead:
            return TIMEOUT, "$ openssl s_client ...\n超时（10 秒）\n"
        if version == "1.3":
            return NO_TLS13, "$ openssl s_client ... -tls1_3\n"
        return HandshakeResult(True), TLS12_OUTPUT

    monkeypatch.setattr(probe, "handshake_raw", raw)
    return calls


def fake_addresses(monkeypatch, dead, alive):
    """域名有 dead + alive 这些地址：dead 里的握手没回应，alive 里的握得上。返回试过的 (地址, 小 ClientHello, 只到 TLS 1.2)。"""
    tried = []

    def fetch_at(scheme, host, port, path, timeout, family, sockaddr, small_hello=False, max_tls12=False):
        tried.append((sockaddr[0], small_hello, max_tls12))
        if sockaddr[0] in dead:
            raise STALL
        return web.Page(200, {}, "TLSv1.2", [b"a", b"b"], sockaddr[0])

    monkeypatch.setattr(web, "_fetch_at", fetch_at)
    monkeypatch.setattr(web, "_addresses", lambda host, port: [(socket.AF_INET, (a, port)) for a in (*dead, *alive)])
    return tried


def one_address(monkeypatch, address="192.0.2.9"):
    """域名只有一个地址：不用逐个地址去试。"""
    monkeypatch.setattr(web, "_addresses", lambda host, port: [(socket.AF_INET, (address, port))])
    monkeypatch.setattr(web, "_fetch_at", lambda *a, **k: pytest.fail("只有一个地址、访问又顺利：不用逐个地址去试"))


PQ = ":".join(probe.PQ_CANDIDATES)


def test_a_healthy_site_gets_four_handshakes_at_the_address_it_used(monkeypatch, tmp_path, capsys):
    visit = web.Visit(host="old.example", tls_version="TLSv1.2", chain=[b"a", b"b"], status=200, headers={"server": "nginx"}, address="192.0.2.9")
    monkeypatch.setattr(web, "visit", lambda host, port=443: visit)
    monkeypatch.setattr(probe, "pq_groups", lambda: probe.PQ_CANDIDATES)
    one_address(monkeypatch)
    calls = fake_handshakes(monkeypatch)
    out = tmp_path / "doctor.txt"
    doctor.run("old.example", str(out))
    text = capsys.readouterr().out
    # 四次握手都连访问首页时用的那个地址
    assert calls == [(None, "1.3", "192.0.2.9"), (PQ, "1.3", "192.0.2.9"), (probe.CLASSIC_GROUPS, "1.3", "192.0.2.9"), (None, None, "192.0.2.9")]
    assert "最后落在：old.example，连的地址：192.0.2.9" in text
    assert "== 和 old.example 握手（OpenSSL 命令行，连 192.0.2.9） ==" in text
    assert "默认握手：alert 70，密钥交换组 -，握手签名 -" in text
    assert "  原因：服务器回了 TLS alert 70（协议版本不支持）" in text
    assert "不限 TLS 版本：ok，协议 TLSv1.2，加密套件 ECDHE-RSA-AES128-GCM-SHA256" in text
    assert "每个各握一次手" not in text and "换几种 ClientHello" not in text
    saved = out.read_text(encoding="utf-8")
    assert "===== 不限 TLS 版本 =====" in saved and "New, TLSv1.2, Cipher is" in saved


def test_a_healthy_site_with_several_addresses_gets_each_one_checked(monkeypatch, tmp_path, capsys):
    # 访问顺利，但域名有两个地址：每个各握一次手，看两台服务器是不是一样。不用换 ClientHello
    visit = web.Visit(host="two.example", tls_version="TLSv1.2", chain=[b"a"], status=200, address="192.0.2.1")
    monkeypatch.setattr(web, "visit", lambda host, port=443: visit)
    monkeypatch.setattr(probe, "pq_groups", lambda: probe.PQ_CANDIDATES)
    tried = fake_addresses(monkeypatch, dead=[], alive=["192.0.2.1", "192.0.2.2"])
    calls = fake_handshakes(monkeypatch)
    doctor.run("two.example", str(tmp_path / "doctor.txt"))
    text = capsys.readouterr().out
    assert "== 这个域名有 2 个地址，每个各握一次手 ==" in text
    assert "192.0.2.2：访问首页用的 TLS 库 握上了（TLSv1.2）；OpenSSL 命令行 握上了（TLSv1.2）" in text
    assert tried == [("192.0.2.1", False, False), ("192.0.2.2", False, False)] and "换几种 ClientHello" not in text
    assert [address for _, _, address in calls] == ["192.0.2.1", "192.0.2.2"] + ["192.0.2.1"] * 4


def test_a_failed_handshake_checks_every_address(monkeypatch, tmp_path, capsys):
    # 连得上，但访问首页时 TLS 握手没成：每个地址各握一次手，再对握得上的那个换几种 ClientHello
    monkeypatch.setattr(web, "visit", lambda host, port=443: web.Visit(host=host, error="TLS 握手没完成：超时"))
    monkeypatch.setattr(probe, "pq_groups", lambda: probe.PQ_CANDIDATES)
    tried = fake_addresses(monkeypatch, dead=["192.0.2.1"], alive=["192.0.2.2", "192.0.2.3"])
    calls = fake_handshakes(monkeypatch, dead=["192.0.2.1"])
    out = tmp_path / "doctor.txt"
    doctor.run("stuck.example", str(out))
    text = capsys.readouterr().out
    assert "连得上，但 TLS 握手没成，证书没拿到：TLS 握手没完成：超时" in text
    assert "192.0.2.1：访问首页用的 TLS 库 TLS 握手没完成：超时；OpenSSL 命令行 超时（10 秒）" in text
    assert "== 这个域名有 3 个地址，每个各握一次手 ==" in text
    assert "192.0.2.2：访问首页用的 TLS 库 握上了（TLSv1.2）；OpenSSL 命令行 握上了（TLSv1.2）" in text
    assert "== 对 192.0.2.2 换几种 ClientHello 各试一次（访问首页用的 TLS 库） ==" in text
    assert "最高只到 TLS 1.2：握上了，TLSv1.2，证书链 2 张，HTTP 状态码 200" in text
    # 先每个地址一次；再对第一个握得上的地址试三种 ClientHello
    assert tried == [("192.0.2.1", False, False), ("192.0.2.2", False, False), ("192.0.2.3", False, False),
                     ("192.0.2.2", False, False), ("192.0.2.2", True, False), ("192.0.2.2", False, True)]
    # OpenSSL：先每个地址一次不限版本的握手；后面几次都连握得上的那个地址，握手没成的网站多一次只用 TLS 1.2 的
    assert calls[:3] == [(None, None, "192.0.2.1"), (None, None, "192.0.2.2"), (None, None, "192.0.2.3")]
    assert calls[3:] == [(None, "1.3", "192.0.2.2"), (PQ, "1.3", "192.0.2.2"), (probe.CLASSIC_GROUPS, "1.3", "192.0.2.2"),
                         (None, None, "192.0.2.2"), (None, "1.2", "192.0.2.2")]
    assert "== 和 stuck.example 握手（OpenSSL 命令行，连 192.0.2.2） ==" in text
    assert "只用 TLS 1.2：ok，协议 TLSv1.2，加密套件 ECDHE-RSA-AES128-GCM-SHA256" in text
    saved = out.read_text(encoding="utf-8")
    assert "===== 地址 192.0.2.1，不限 TLS 版本 =====" in saved and "===== 地址 192.0.2.2" not in saved  # 握手没成的才留原始输出


def test_a_skipped_address_gets_the_same_checks(monkeypatch, tmp_path, capsys):
    # 访问首页成了，但排在前面的地址握手没回应：一样逐个地址看一遍
    visit = web.Visit(host="multi.example", tls_version="TLSv1.2", chain=[b"a"], status=200, address="192.0.2.2", skipped=["192.0.2.1"])
    monkeypatch.setattr(web, "visit", lambda host, port=443: visit)
    monkeypatch.setattr(probe, "pq_groups", lambda: probe.PQ_CANDIDATES)
    fake_addresses(monkeypatch, dead=["192.0.2.1"], alive=["192.0.2.2"])
    calls = fake_handshakes(monkeypatch, dead=["192.0.2.1"])
    doctor.run("multi.example", str(tmp_path / "doctor.txt"))
    text = capsys.readouterr().out
    assert "最后落在：multi.example，连的地址：192.0.2.2" in text
    assert "排在它前面、握手没回应而被跳过的地址：192.0.2.1" in text
    assert "192.0.2.1：访问首页用的 TLS 库 TLS 握手没完成：超时；OpenSSL 命令行 超时（10 秒）" in text
    assert "== 对 192.0.2.2 换几种 ClientHello 各试一次" in text
    assert [address for _, _, address in calls[2:]] == ["192.0.2.2"] * 4  # 握手成了的网站不用多做只用 TLS 1.2 的那次


def test_when_no_address_answers_openssl_picks_its_own(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(web, "visit", lambda host, port=443: web.Visit(host=host, error="TLS 握手没完成：超时"))
    monkeypatch.setattr(probe, "pq_groups", lambda: probe.PQ_CANDIDATES)
    tried = fake_addresses(monkeypatch, dead=["192.0.2.1", "192.0.2.2"], alive=[])
    calls = fake_handshakes(monkeypatch, dead=["192.0.2.1", "192.0.2.2"])
    doctor.run("silent.example", str(tmp_path / "doctor.txt"))
    text = capsys.readouterr().out
    assert "== 对 192.0.2.1 换几种 ClientHello 各试一次" in text  # 没有握得上的：拿第一个地址试
    assert [address for address, _, _ in tried] == ["192.0.2.1", "192.0.2.2", "192.0.2.1", "192.0.2.1", "192.0.2.1"]
    assert [address for _, _, address in calls[2:]] == [None] * 5 and "== 和 silent.example 握手（OpenSSL 命令行） ==" in text


def test_an_unreachable_site_is_not_probed_address_by_address(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(web, "visit", lambda host, port=443: web.Visit(host=host, error="域名解析失败", unreachable=True))
    monkeypatch.setattr(probe, "pq_groups", lambda: probe.PQ_CANDIDATES)
    monkeypatch.setattr(web, "_addresses", lambda host, port: pytest.fail("连都连不上：不用再去查地址"))
    calls = fake_handshakes(monkeypatch)
    doctor.run("nowhere.example", str(tmp_path / "doctor.txt"))
    text = capsys.readouterr().out
    assert "连不上：域名解析失败" in text and "每个各握一次手" not in text
    assert [address for _, _, address in calls] == [None] * 4


def test_more_addresses_than_the_limit(monkeypatch, tmp_path, capsys):
    many = [f"192.0.2.{n}" for n in range(1, 10)]
    visit = web.Visit(host="many.example", tls_version="TLSv1.3", chain=[b"a"], status=200, address=many[0])
    monkeypatch.setattr(web, "visit", lambda host, port=443: visit)
    monkeypatch.setattr(probe, "pq_groups", lambda: probe.PQ_CANDIDATES)
    tried = fake_addresses(monkeypatch, dead=[], alive=many)
    fake_handshakes(monkeypatch)
    doctor.run("many.example", str(tmp_path / "doctor.txt"))
    assert "== 这个域名有 9 个地址，每个各握一次手，只试前 6 个 ==" in capsys.readouterr().out
    assert [address for address, _, _ in tried] == many[:6]


@needs_servers
def test_doctor_on_the_tls12_only_local_server(tmp_path, capsys):
    out = tmp_path / "doctor.txt"
    doctor.run("localhost:8445", str(out))
    text = capsys.readouterr().out
    assert "最后落在：localhost:8445，连的地址：" in text and "协议：TLSv1.2" in text
    assert "连的地址：127.0.0.1" in text or "连的地址：::1" in text
    assert "默认握手：alert 70" in text
    assert "不限 TLS 版本：ok，协议 TLSv1.2，加密套件 " in text
    assert "换几种 ClientHello" not in text
    saved = out.read_text(encoding="utf-8")
    for title in ("默认握手", "只给后量子组", "只给传统组", "不限 TLS 版本"):
        assert saved.count(f"===== {title} =====") == 1, title
    assert "只用 TLS 1.2" not in saved
