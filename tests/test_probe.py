"""验收：probe.py。

连本地服务器的测试要先另开一个终端跑：bash tests/local_servers.sh
没开的话这几条会被跳过（显示 s），不算失败。
"""

import os
import re
import socket
import struct
import subprocess
import threading
import time

import pytest

from pqready.probe import (
    PQ_CANDIDATES,
    HandshakeResult,
    command,
    find_openssl,
    handshake,
    handshake_raw,
    negotiated_group,
    pq_groups,
    supports_pq_kex,
    supports_tls13,
    supports_tls13_classic,
)


def fresh():
    """find_openssl 和 pq_groups 都有缓存：先清掉，环境变量的改动才生效。"""
    find_openssl.cache_clear()
    pq_groups.cache_clear()


@pytest.fixture(autouse=True)
def _clear_cache():
    fresh()
    yield
    fresh()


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


# ---------- find_openssl、pq_groups ----------

def test_find_openssl_is_35_or_newer():
    out = subprocess.run([find_openssl(), "version"], capture_output=True, text=True).stdout
    m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    assert m and (int(m[1]), int(m[2])) >= (3, 5), out


def test_env_var_wins(monkeypatch, tmp_path):
    link = tmp_path / "openssl"
    link.symlink_to(find_openssl())
    monkeypatch.setenv("PQREADY_OPENSSL", str(link))
    fresh()
    assert find_openssl() == str(link)


def fake_openssl(tmp_path, version_line):
    """一个假的 openssl：不管问什么都只打印这一行版本号。"""
    path = tmp_path / "fake-openssl"
    path.write_text(f'#!/bin/sh\necho "{version_line}"\n', encoding="utf-8")
    path.chmod(0o755)
    return str(path)


@pytest.mark.parametrize("version_line", ["LibreSSL 3.3.6", "OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)"])
def test_rejects_libressl_and_old_openssl(monkeypatch, tmp_path, version_line):
    # Mac 自带的是 LibreSSL；3.5 之前的 OpenSSL 不认识后量子混合组
    monkeypatch.setenv("PQREADY_OPENSSL", fake_openssl(tmp_path, version_line))
    with pytest.raises(RuntimeError, match="需要 OpenSSL 3.5 以上") as exc:
        find_openssl()
    assert exc.type is not NotImplementedError


def test_without_homebrew_the_openssl_on_path_is_used(monkeypatch, tmp_path):
    # Linux 上没有 Homebrew：用 PATH 里的 openssl（每周自动扫描就是这样跑的）
    fake = fake_openssl(tmp_path, "OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)")
    monkeypatch.delenv("PQREADY_OPENSSL", raising=False)
    monkeypatch.setattr("pqready.probe.shutil.which", lambda name: fake if name == "openssl" else None)
    assert find_openssl() == fake


def test_no_openssl_at_all(monkeypatch):
    monkeypatch.delenv("PQREADY_OPENSSL", raising=False)
    monkeypatch.setattr("pqready.probe.shutil.which", lambda name: None)
    with pytest.raises(RuntimeError, match="没找到 openssl"):
        find_openssl()


def test_openssl_knows_all_three_hybrid_groups():
    assert pq_groups() == PQ_CANDIDATES


def test_unknown_group_is_filtered_out(monkeypatch):
    # 候选里混进一个不存在的组名：探测时应该被筛掉，不影响别的组
    monkeypatch.setattr("pqready.probe.PQ_CANDIDATES", (*PQ_CANDIDATES, "NoSuchGroup123"))
    assert pq_groups() == PQ_CANDIDATES


def test_how():
    assert HandshakeResult(True, group="X25519MLKEM768").how == "ok"
    assert HandshakeResult(False, "…", "alert", alert=40).how == "alert 40"
    assert HandshakeResult(False, "…", "closed").how == "closed"
    assert HandshakeResult(False, "超时（10 秒）", "timeout").how == "timeout"


def test_reset_is_its_own_kind_of_failure():
    # 对方收到 ClientHello 就重置连接，不回 alert（实测 outlook.live.com 对只有后量子组的握手就是这样）
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()

        def reset_once():
            conn, _ = srv.accept()
            conn.recv(4096)
            conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # 关的时候发 RST
            conn.close()

        thread = threading.Thread(target=reset_once, daemon=True)
        thread.start()
        r = handshake("127.0.0.1", srv.getsockname()[1])
        thread.join()
    assert (r.ok, r.failure, r.how, r.detail) == (False, "reset", "reset", "连接被对方重置")


# ---------- 从 s_client 的输出里读密钥交换组 ----------

@pytest.mark.parametrize(
    "line, group",
    [
        # OpenSSL 3.5 的 s_client 原样输出（apps/lib/s_cb.c 的 ssl_print_tmp_key）
        ("Negotiated TLS1.3 group: X25519MLKEM768", "X25519MLKEM768"),  # 混合组
        ("Negotiated TLS1.3 group: SecP256r1MLKEM768", "SecP256r1MLKEM768"),
        ("Peer Temp Key: X25519, 253 bits", "X25519"),  # 传统组没有上面那种写法
        ("Peer Temp Key: ECDH, prime256v1, 256 bits", "P-256"),
        ("Peer Temp Key: ECDH, secp384r1, 384 bits", "P-384"),
        ("Peer Temp Key: ECDH, brainpoolP256r1, 256 bits", "brainpoolP256r1"),  # 没有别名的曲线原样返回
        ("Peer Temp Key: DH, 2048 bits", "ffdhe2048"),
        ("Server Temp Key: X25519, 253 bits", "X25519"),  # OpenSSL 3.2 之前的叫法
        ("Verification: OK", ""),
    ],
)
def test_negotiated_group(line, group):
    output = f"---\nPeer signing digest: SHA256\nPeer signature type: rsa_pss_rsae_sha256\n{line}\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\n"
    assert negotiated_group(output) == group


# ---------- 本地测试服务器 ----------

@needs_servers
@pytest.mark.parametrize(
    "port, tls13, pq",
    [(8443, True, True), (8444, True, False), (8445, False, False)],
)
def test_local_servers(port, tls13, pq):
    assert supports_tls13("localhost", port).ok is tls13
    assert supports_pq_kex("localhost", port).ok is pq


def test_command_can_change_or_drop_the_version_flag():
    assert command("example.com")[-1] == "-tls1_3"  # 扫描用的默认值：强制 TLS 1.3
    assert command("example.com", 443, "X25519", "1.2")[-3:] == ["-tls1_2", "-groups", "X25519"]
    assert not [arg for arg in command("example.com", 443, None, None) if arg.startswith("-tls")]


def test_command_can_connect_to_one_address_and_keep_the_name():
    # 指定地址：连的是那个 IP，握手时报的域名（SNI）还是原来的
    v4 = command("www.example.com", 443, None, "1.3", "192.0.2.7")
    assert v4[v4.index("-connect") + 1] == "192.0.2.7:443" and v4[v4.index("-servername") + 1] == "www.example.com"
    v6 = command("www.example.com", 8443, address="2001:db8::7")
    assert v6[v6.index("-connect") + 1] == "[2001:db8::7]:8443"  # IPv6 地址加方括号
    plain = command("www.example.com")
    assert plain[plain.index("-connect") + 1] == "www.example.com:443"


def _loopback(port):
    """本机测试服务器在哪个回环地址上能连：一般是 127.0.0.1，个别系统只在 ::1 上。"""
    for address in ("127.0.0.1", "::1"):
        try:
            with socket.create_connection((address, port), timeout=1):
                return address
        except OSError:
            pass
    raise AssertionError(f"本机 {port} 端口连不上")


@needs_servers
def test_handshake_with_an_address():
    # 用一个解析不了的名字、指定连本机：握手照样成，说明连的是给的地址，名字只用在握手里
    here = _loopback(8443)
    target = f"[{here}]" if ":" in here else here
    result, raw = handshake_raw("pq-ready.invalid", 8443, address=here)
    assert result.ok and result.group == "X25519MLKEM768"
    assert f"-connect {target}:8443 -servername pq-ready.invalid" in raw
    assert handshake("pq-ready.invalid", 8445, address=here).how == "alert 70"
    assert supports_pq_kex("pq-ready.invalid", 8446, address=here).group == "SecP256r1MLKEM768"
    assert not handshake("pq-ready.invalid", 8443, timeout=5).ok  # 不给地址：名字解析不了，连不上


@needs_servers
def test_handshake_with_another_version_is_for_diagnosis():
    # 8445 只有 TLS 1.2：强制 TLS 1.3 被拒，不限版本就握成 TLS 1.2
    assert handshake_raw("localhost", 8445)[0].how == "alert 70"
    free, raw = handshake_raw("localhost", 8445, version=None)
    assert free.ok and re.search(r"^\s*Protocol\s*: TLSv1\.2", raw, re.M)
    # 8443 只有 TLS 1.3：只用 TLS 1.2 去握被拒，不限版本握成 TLS 1.3
    assert handshake_raw("localhost", 8443, version="1.2")[0].how == "alert 70"
    assert handshake_raw("localhost", 8443, version=None)[0].group == "X25519MLKEM768"


@needs_servers
def test_local_servers_refuse_with_alert():
    # OpenSSL 的服务器不支持时会回 TLS alert：40 是握手失败，70 是协议版本不支持
    assert supports_pq_kex("localhost", 8444).how == "alert 40"
    assert supports_tls13("localhost", 8445).how == "alert 70"


@needs_servers
def test_group_and_signature_are_reported():
    default = supports_tls13("localhost", 8443)  # 默认的 ClientHello 带后量子 key share，服务器支持就会选它
    assert (default.group, default.sig) == ("X25519MLKEM768", "ecdsa_secp256r1_sha256")
    assert supports_pq_kex("localhost", 8443).group == "X25519MLKEM768"
    assert supports_tls13("localhost", 8444).group == "X25519"  # 服务器没有后量子组
    classic = supports_tls13_classic("localhost", 8443)  # 只给传统组：同一台服务器协商出的就是 X25519
    assert (classic.ok, classic.group) == (True, "X25519")


@needs_8446
def test_server_with_another_hybrid_group():
    # 8446 只支持 SecP256r1MLKEM768：只给 X25519MLKEM768 会被拒绝，三个组都给就能握手成功
    assert handshake("localhost", 8446, groups="X25519MLKEM768").how == "alert 40"
    r = supports_pq_kex("localhost", 8446)
    assert (r.ok, r.group) == (True, "SecP256r1MLKEM768")
    # 默认的 ClientHello 里没有这个组：同一台服务器，默认握手用的是传统的 X25519
    assert supports_tls13("localhost", 8446).group == "X25519"


@needs_8446  # 新版脚本里 8444 才有 P-256
def test_p256_group_is_recognized():
    r = handshake("localhost", 8444, groups="P-256")
    if r.how == "alert 40":
        pytest.skip("8444 是旧版脚本起的，没有 P-256：把测试服务器全部 Ctrl+C 掉，重新跑 bash tests/local_servers.sh")
    assert (r.ok, r.group) == (True, "P-256")


# ---------- 出错时返回失败，不能崩；并且分得清是哪一种失败 ----------

def test_closed_port_is_failure_not_crash():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    r = handshake("localhost", port, timeout=5)
    assert r.ok is False and r.detail
    assert r.failure == "other"


def test_silent_server_times_out():
    # 只接 TCP 连接、从不回 TLS 的服务器：必须在 timeout 左右放弃
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        start = time.monotonic()
        r = handshake("127.0.0.1", srv.getsockname()[1], timeout=2)
        assert r.ok is False and r.failure == "timeout"
        assert time.monotonic() - start < 6


def _recv_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


def answer_once(reply: bytes) -> int:
    """起一台假服务器：读完 ClientHello，回 reply（可以为空），然后关连接。返回端口。"""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def serve():
        with srv:
            conn, _ = srv.accept()
            with conn:
                header = _recv_exact(conn, 5)  # TLS 记录头：类型 1 字节、版本 2 字节、长度 2 字节
                _recv_exact(conn, int.from_bytes(header[3:5], "big"))
                if reply:
                    conn.sendall(reply)

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


# TLS alert 记录：0x15 = alert，0x0303 = 版本，0x0002 = 长度，后面两字节是级别和编号
CLOSE_NOTIFY = bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00])  # 警告级，编号 0
HANDSHAKE_FAILURE = bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])  # 致命级，编号 40


@pytest.mark.parametrize(
    "reply, how",
    [(HANDSHAKE_FAILURE, "alert 40"), (CLOSE_NOTIFY, "closed"), (b"", "closed")],
    ids=["alert", "close_notify", "plain_close"],
)
def test_failure_kinds(reply, how):
    # 真实网站拒绝握手的三种做法：回 alert、回 close_notify 再断开、什么都不回就断开
    r = handshake("127.0.0.1", answer_once(reply), timeout=5)
    assert r.ok is False
    assert r.how == how, r
    assert r.detail and not r.detail.startswith("Connecting to")
