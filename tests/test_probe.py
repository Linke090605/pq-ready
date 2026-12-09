"""第 2 周验收：probe.py。

连本地服务器的测试要先另开一个终端跑：bash tests/local_servers.sh
没开的话这几条会被跳过（显示 s），不算失败。
"""

import os
import re
import socket
import subprocess
import threading
import time

import pytest

from pqready.probe import find_openssl, handshake, supports_pq_kex, supports_tls13


def fresh():
    """如果 find_openssl 用了 functools.cache，先清掉缓存，环境变量的改动才生效。"""
    getattr(find_openssl, "cache_clear", lambda: None)()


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


# ---------- find_openssl ----------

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


@pytest.mark.skipif(not os.path.exists("/usr/bin/openssl"), reason="没有系统自带的 openssl")
def test_rejects_macos_libressl(monkeypatch):
    monkeypatch.setenv("PQREADY_OPENSSL", "/usr/bin/openssl")
    with pytest.raises(RuntimeError) as exc:
        find_openssl()
    assert exc.type is not NotImplementedError  # 桩代码的 NotImplementedError 也是 RuntimeError 的子类


# ---------- 三台本地测试服务器 ----------

@needs_servers
@pytest.mark.parametrize(
    "port, tls13, pq",
    [(8443, True, True), (8444, True, False), (8445, False, False)],
)
def test_local_servers(port, tls13, pq):
    assert supports_tls13("localhost", port).ok is tls13
    assert supports_pq_kex("localhost", port).ok is pq


@needs_servers
def test_local_servers_refuse_with_alert():
    # OpenSSL 的服务器不支持时会回 TLS alert
    assert supports_pq_kex("localhost", 8444).failure == "alert"
    assert supports_tls13("localhost", 8445).failure == "alert"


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
    "reply, failure",
    [(HANDSHAKE_FAILURE, "alert"), (CLOSE_NOTIFY, "closed"), (b"", "closed")],
    ids=["alert", "close_notify", "plain_close"],
)
def test_failure_kinds(reply, failure):
    # 真实网站拒绝握手的三种做法：回 alert、回 close_notify 再断开、什么都不回就断开
    r = handshake("127.0.0.1", answer_once(reply), timeout=5)
    assert r.ok is False
    assert r.failure == failure, r
    assert r.detail and not r.detail.startswith("Connecting to")
