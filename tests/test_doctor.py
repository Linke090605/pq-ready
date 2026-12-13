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
TLS12_OUTPUT = "$ openssl s_client ...\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES128-GCM-SHA256\nProtocol: TLSv1.2\n"


def fake_handshakes(monkeypatch):
    """不真的握手：强制 TLS 1.3 的都被拒，其余的握成 TLS 1.2。返回记录每次用的 (组, 版本) 的列表。"""
    calls = []

    def raw(host, port=443, *, groups=None, timeout=10.0, version="1.3"):
        calls.append((groups, version))
        if version == "1.3":
            return NO_TLS13, "$ openssl s_client ... -tls1_3\n"
        return HandshakeResult(True), TLS12_OUTPUT

    monkeypatch.setattr(probe, "handshake_raw", raw)
    return calls


def test_a_healthy_site_gets_four_handshakes(monkeypatch, tmp_path, capsys):
    visit = web.Visit(host="old.example", tls_version="TLSv1.2", chain=[b"a", b"b"], status=200, headers={"server": "nginx"})
    monkeypatch.setattr(web, "visit", lambda host, port=443: visit)
    monkeypatch.setattr(web, "_fetch", lambda *a, **k: pytest.fail("握手正常的网站不用换 ClientHello 再试"))
    calls = fake_handshakes(monkeypatch)
    out = tmp_path / "doctor.txt"
    doctor.run("old.example", str(out))
    text = capsys.readouterr().out
    assert [version for _, version in calls] == ["1.3", "1.3", "1.3", None]
    assert calls[1][0] == ":".join(probe.pq_groups()) and calls[2][0] == probe.CLASSIC_GROUPS
    assert "默认握手：alert 70，密钥交换组 -，握手签名 -" in text
    assert "  原因：服务器回了 TLS alert 70（协议版本不支持）" in text
    assert "不限 TLS 版本：ok，协议 TLSv1.2，加密套件 ECDHE-RSA-AES128-GCM-SHA256" in text
    assert "换几种 ClientHello" not in text
    saved = out.read_text(encoding="utf-8")
    assert "===== 不限 TLS 版本 =====" in saved and "New, TLSv1.2, Cipher is" in saved


def test_a_failed_handshake_gets_extra_checks(monkeypatch, tmp_path, capsys):
    # 连得上，但访问首页时 TLS 握手没成：换几种 ClientHello 各试一次，再多做一次只用 TLS 1.2 的握手
    monkeypatch.setattr(web, "visit", lambda host, port=443: web.Visit(host=host, error="TLS 握手没完成：超时"))
    tried = []

    def fetch(scheme, host, port, path, timeout, small_hello=False, max_tls12=False):
        tried.append((small_hello, max_tls12))
        if max_tls12:
            return 200, {}, "TLSv1.2", [b"a", b"b"]
        raise web.NoAnswer(1, "TLS 握手没完成：超时")

    monkeypatch.setattr(web, "_fetch", fetch)
    addresses = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ("192.0.2.1", "192.0.2.2", "192.0.2.1")]
    monkeypatch.setattr(doctor.socket, "getaddrinfo", lambda *a, **k: addresses)
    calls = fake_handshakes(monkeypatch)
    doctor.run("stuck.example", str(tmp_path / "doctor.txt"))
    text = capsys.readouterr().out
    assert "证书没拿到：TLS 握手没完成：超时" in text
    assert "DNS 解析到：192.0.2.1、192.0.2.2\n" in text
    assert tried == [(False, False), (True, False), (False, True)]
    assert "默认（TLS 1.2 和 1.3 都行，带后量子密钥）：TLS 握手没完成：超时" in text
    assert "只带传统组（小 ClientHello）：TLS 握手没完成：超时" in text
    assert "最高只到 TLS 1.2：握上了，TLSv1.2，证书链 2 张，HTTP 状态码 200" in text
    assert [version for _, version in calls] == ["1.3", "1.3", "1.3", None, "1.2"]
    assert "只用 TLS 1.2：ok，协议 TLSv1.2，加密套件 ECDHE-RSA-AES128-GCM-SHA256" in text


def test_an_unreachable_site_is_not_probed_with_other_hellos(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(web, "visit", lambda host, port=443: web.Visit(host=host, error="域名解析失败", unreachable=True))
    monkeypatch.setattr(web, "_fetch", lambda *a, **k: pytest.fail("连都连不上，不用再试"))
    calls = fake_handshakes(monkeypatch)
    doctor.run("nowhere.example", str(tmp_path / "doctor.txt"))
    text = capsys.readouterr().out
    assert "连不上：域名解析失败" in text and "换几种 ClientHello" not in text
    assert len(calls) == 4


@needs_servers
def test_doctor_on_the_tls12_only_local_server(tmp_path, capsys):
    out = tmp_path / "doctor.txt"
    doctor.run("localhost:8445", str(out))
    text = capsys.readouterr().out
    assert "最后落在：localhost:8445" in text and "协议：TLSv1.2" in text
    assert "默认握手：alert 70" in text
    assert "不限 TLS 版本：ok，协议 TLSv1.2，加密套件 " in text
    assert "换几种 ClientHello" not in text
    assert out.read_text(encoding="utf-8").count("=====") == 8  # 四次握手，每次一个标题
