"""验收：web.py。不联网：在本机起几台带证书的小服务器，看 visit() 跟跳转跟得对不对。"""

import http.server
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pqready import web


@pytest.fixture(scope="module")
def tls(tmp_path_factory):
    """一个装好自签名证书的服务器端 TLS 配置。"""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    folder = tmp_path_factory.mktemp("tls")
    (folder / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    return ctx


@pytest.fixture
def serve(tls):
    """serve(routes) 起一台 HTTPS 服务器，返回 (端口, 被访问过的路径列表)。

    routes 是 {路径: (状态码, {响应头})}，没列出的路径回 404。
    """
    servers = []

    def start(routes):
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                status, headers = routes.get(self.path, (404, {}))
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv.server_address[1], hits

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def test_follows_redirect_and_returns_tls_details(serve):
    b, b_hits = serve({"/": (200, {"Server": "cloudflare", "CF-RAY": "abc-EWR"})})
    a, a_hits = serve({"/": (301, {"Location": f"https://localhost:{b}/"})})
    v = web.visit("localhost", a)
    assert v.host == f"localhost:{b}" and (a_hits, b_hits) == (["/"], ["/"])
    assert not v.unreachable and v.error == ""
    assert v.tls_version in ("TLSv1.2", "TLSv1.3")
    assert v.headers["cf-ray"] == "abc-EWR" and web.detect_cdn(v.headers, v.cname) == "Cloudflare"
    subject = x509.load_der_x509_certificate(v.chain[0]).subject.rfc4514_string()
    assert len(v.chain) == 1 and subject == "CN=localhost"


def test_relative_redirect_keeps_the_host(serve):
    a, hits = serve({"/": (302, {"Location": "/home?lang=en"}), "/home?lang=en": (200, {})})
    assert web.visit("localhost", a).host == f"localhost:{a}"
    assert hits == ["/", "/home?lang=en"]


def test_does_not_follow_to_another_site(serve):
    b, b_hits = serve({"/": (200, {})})
    a, _ = serve({"/": (302, {"Location": f"https://127.0.0.1:{b}/"})})  # 127.0.0.1 不算 localhost 这个网站
    v = web.visit("localhost", a)
    assert (v.host, v.redirect) == (f"localhost:{a}", "127.0.0.1")  # 不跟，但记下它想去哪
    assert b_hits == []


@pytest.mark.parametrize("location", ["https://localhost:port/", "https://[bad/"], ids=["port", "brackets"])
def test_broken_location_is_not_followed(serve, location):
    a, hits = serve({"/": (302, {"Location": location})})
    v = web.visit("localhost", a)
    assert v.host == f"localhost:{a}" and not v.unreachable and hits == ["/"]


def test_redirect_loop_stops(serve):
    a, hits = serve({"/": (302, {"Location": "/a"}), "/a": (302, {"Location": "/"})})
    assert web.visit("localhost", a).host == f"localhost:{a}"
    assert hits == ["/", "/a"]


def test_many_redirects_stop_at_the_limit(serve):
    routes = {"/": (302, {"Location": "/1"})}
    routes.update({f"/{i}": (302, {"Location": f"/{i + 1}"}) for i in range(1, 20)})
    a, hits = serve(routes)
    web.visit("localhost", a)
    assert len(hits) == web.MAX_HOPS + 1


def test_closed_port_is_unreachable():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    v = web.visit("localhost", port)
    assert v.unreachable and v.error == "拒绝连接" and v.chain == []


def test_tls_works_but_no_http_answer(tls):
    # 握手成功后服务器直接挂断：没有响应头，但证书照样拿得到
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def serve_once():
        with srv:
            conn, _ = srv.accept()
            try:
                tls.wrap_socket(conn, server_side=True).close()
            except OSError:
                conn.close()

    threading.Thread(target=serve_once, daemon=True).start()
    v = web.visit("127.0.0.1", srv.getsockname()[1])
    assert len(v.chain) == 1 and v.headers == {} and not v.unreachable


def test_tcp_connects_but_tls_never_answers():
    # 端口连得上，但对方从不回 TLS：这不算“连不上”，后面还要用 openssl 换一种握手再试
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        v = web.visit("127.0.0.1", srv.getsockname()[1], timeout=2)
    assert not v.unreachable and v.chain == []
    assert v.error == "TLS 握手没完成：超时"


# ---------- 用假的 _fetch 测走不到的情况 ----------

def fake_fetch(monkeypatch, answers):
    """answers 是 {(协议, 主机, 端口): 返回值或要抛的异常}。返回调用记录。"""
    calls = []

    def fetch(scheme, host, port, path, timeout, small_hello=False):
        key = (scheme, host, port, "small") if small_hello else (scheme, host, port)
        calls.append(key)
        answer = answers[key]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, web.Page) else web.Page(*answer)  # (状态码, 响应头, TLS 版本, 证书链)

    monkeypatch.setattr(web, "_fetch", fetch)
    monkeypatch.setattr(web, "_cname", lambda host: f"{host}.edgekey.net")
    return calls


def test_root_domain_without_https_is_followed_through_port_80(monkeypatch):
    calls = fake_fetch(monkeypatch, {
        ("https", "example.com", 443): ConnectionRefusedError(61, "Connection refused"),
        ("http", "example.com", 80): (301, {"location": "https://www.example.com/"}, "", []),
        ("https", "www.example.com", 443): (200, {"server": "nginx"}, "TLSv1.3", [b"der"]),
    })
    v = web.visit("Example.com")
    assert calls == [("https", "example.com", 443), ("http", "example.com", 80), ("https", "www.example.com", 443)]
    assert (v.host, v.tls_version, v.chain, v.unreachable) == ("www.example.com", "TLSv1.3", [b"der"], False)
    assert v.cname == "www.example.com.edgekey.net" and web.detect_cdn(v.headers, v.cname) == "Akamai"


def test_login_redirect_is_not_followed(monkeypatch):
    # 实测：weibo.com 把没登录的人临时带去 passport.weibo.com。那是另一台服务器，不能拿它的结果当 weibo.com 的
    calls = fake_fetch(monkeypatch, {
        ("https", "weibo.com", 443): (302, {"location": "https://passport.weibo.com/visitor/visitor?entry=miniblog"}, "TLSv1.2", [b"der"]),
    })
    v = web.visit("weibo.com")
    assert calls == [("https", "weibo.com", 443)]
    assert (v.host, v.tls_version, v.redirect) == ("weibo.com", "TLSv1.2", "passport.weibo.com")


def test_root_goes_to_www_and_stops_there(monkeypatch):
    # jd.com → www.jd.com 跟；www.jd.com → corporate.jd.com（海外访问者才会被带去的另一个站）不跟
    calls = fake_fetch(monkeypatch, {
        ("https", "jd.com", 443): (301, {"location": "https://www.jd.com/"}, "TLSv1.2", [b"apex"]),
        ("https", "www.jd.com", 443): (302, {"location": "https://corporate.jd.com/"}, "TLSv1.3", [b"www"]),
    })
    v = web.visit("jd.com")
    assert calls == [("https", "jd.com", 443), ("https", "www.jd.com", 443)]
    assert (v.host, v.chain, v.redirect) == ("www.jd.com", [b"www"], "corporate.jd.com")


def test_www_can_go_back_to_the_root(monkeypatch):
    calls = fake_fetch(monkeypatch, {
        ("https", "www.github.com", 443): (301, {"location": "https://github.com/"}, "TLSv1.3", [b"www"]),
        ("https", "github.com", 443): (200, {"server": "github.com"}, "TLSv1.3", [b"apex"]),
    })
    v = web.visit("www.github.com")
    assert (v.host, v.chain, v.redirect) == ("github.com", [b"apex"], "")


def test_dead_host_is_unreachable(monkeypatch):
    calls = fake_fetch(monkeypatch, {
        ("https", "example.com", 443): socket.gaierror(8, "nodename nor servname provided, or not known"),
        ("https", "www.example.com", 443): socket.gaierror(8, "nodename nor servname provided, or not known"),
    })
    v = web.visit("example.com")
    assert calls == [("https", "example.com", 443), ("https", "www.example.com", 443)]  # X 解析不了，www.X 也试过了
    assert (v.host, v.unreachable, v.error) == ("example.com", True, "域名解析失败")


# ---------- X 自己不给页面时，看一眼 www.X ----------

NXDOMAIN = socket.gaierror(8, "nodename nor servname provided, or not known")
PAGE = (200, {"server": "nginx"}, "TLSv1.3", [b"www"])


def test_bare_domain_without_an_address_record(monkeypatch):
    # 实测：bop.gov 这个名字本身没有地址记录，网站在 www.bop.gov
    calls = fake_fetch(monkeypatch, {("https", "bop.gov", 443): NXDOMAIN, ("https", "www.bop.gov", 443): PAGE})
    v = web.visit("bop.gov")
    assert calls == [("https", "bop.gov", 443), ("https", "www.bop.gov", 443)]
    assert (v.host, v.chain, v.unreachable, v.status) == ("www.bop.gov", [b"www"], False, 200)


@pytest.mark.parametrize("status", [0, 403, 404, 503])
def test_bare_domain_that_serves_no_page_but_www_does(monkeypatch, status):
    # X 握手成功，但既没给页面也没跳转；www.X 正常给出页面：主站是 www.X
    calls = fake_fetch(monkeypatch, {("https", "pnc.com", 443): (status, {}, "TLSv1.3", [b"apex"]), ("https", "www.pnc.com", 443): PAGE})
    v = web.visit("pnc.com")
    assert calls == [("https", "pnc.com", 443), ("https", "www.pnc.com", 443)]
    assert (v.host, v.chain, v.status) == ("www.pnc.com", [b"www"], 200)


@pytest.mark.parametrize(
    "www_answer",
    [
        (403, {"server": "cloudflare"}, "TLSv1.3", [b"www"]),  # www.X 也不给页面（两边都把我们当机器人挡了）
        (301, {"location": "https://chatgpt.com/"}, "TLSv1.3", [b"www"]),  # www.X 只是把人送回 X
        NXDOMAIN,  # 根本没有 www.X
        ConnectionRefusedError(61, "Connection refused"),
    ],
    ids=["blocked-too", "sends-back", "no-www", "refused"],
)
def test_bare_domain_stays_when_www_is_no_better(monkeypatch, www_answer):
    calls = fake_fetch(monkeypatch, {
        ("https", "chatgpt.com", 443): (403, {"server": "cloudflare"}, "TLSv1.3", [b"apex"]),
        ("https", "www.chatgpt.com", 443): www_answer,
    })
    v = web.visit("chatgpt.com")
    assert calls == [("https", "chatgpt.com", 443), ("https", "www.chatgpt.com", 443)]
    assert (v.host, v.chain, v.status, v.headers) == ("chatgpt.com", [b"apex"], 403, {"server": "cloudflare"})


def test_www_found_this_way_can_still_point_elsewhere(monkeypatch):
    fake_fetch(monkeypatch, {
        ("https", "example.com", 443): (0, {}, "TLSv1.3", [b"apex"]),
        ("https", "www.example.com", 443): (302, {"location": "https://login.example.com/"}, "TLSv1.3", [b"www"]),
    })
    v = web.visit("example.com")
    assert (v.host, v.redirect) == ("www.example.com", "login.example.com")


@pytest.mark.parametrize("host", ["tools.usps.com", "www.pnc.com", "home.treasury.gov"])
def test_only_a_bare_domain_gets_the_www_check(monkeypatch, host):
    # 清单里写的已经是某个具体的主机名：它不给页面，也不去猜 www.<它>
    calls = fake_fetch(monkeypatch, {("https", host, 443): (403, {}, "TLSv1.3", [b"der"])})
    assert web.visit(host).host == host and calls == [("https", host, 443)]


@pytest.mark.parametrize(
    "host, bare",
    [
        ("stanford.edu", True), ("yahoo.co.jp", True), ("sina.com.cn", True), ("bop.gov", True),
        ("www.stanford.edu", False), ("www.yahoo.co.jp", False),
        ("tools.usps.com", False), ("home.treasury.gov", False), ("www.sina.com.cn", False),
        ("localhost", False), ("127.0.0.1", False), ("10.0.0.1", False),
    ],
)
def test_is_bare(host, bare):
    assert web._is_bare(host) is bare


# ---------- 对方不理带后量子密钥的大 ClientHello ----------

STALL = web.NoAnswer(1, "TLS 握手没完成：超时")


def test_small_hello_is_tried_when_the_handshake_gets_no_answer(monkeypatch):
    # 设想的情况（269 个网站的扫描里还没遇到过）：服务器读不了带后量子密钥的大 ClientHello，
    # 默认握手得不到回应，只带传统组的小 ClientHello 才握得成
    calls = fake_fetch(monkeypatch, {
        ("https", "www.example.com", 443): STALL,
        ("https", "www.example.com", 443, "small"): (200, {"server": "nginx"}, "TLSv1.2", [b"der"]),
    })
    v = web.visit("www.example.com")
    assert calls == [("https", "www.example.com", 443), ("https", "www.example.com", 443, "small")]
    assert (v.host, v.tls_version, v.chain, v.small_hello, v.error) == ("www.example.com", "TLSv1.2", [b"der"], True, "")


def test_small_hello_does_not_stick_to_the_next_host(monkeypatch):
    calls = fake_fetch(monkeypatch, {
        ("https", "example.com", 443): STALL,
        ("https", "example.com", 443, "small"): (301, {"location": "https://www.example.com/"}, "TLSv1.2", [b"apex"]),
        ("https", "www.example.com", 443): PAGE,
    })
    v = web.visit("example.com")
    assert calls[-1] == ("https", "www.example.com", 443)  # 换了主机，重新从默认的 ClientHello 试起
    assert (v.host, v.small_hello) == ("www.example.com", False)


def test_no_answer_to_either_hello(monkeypatch):
    calls = fake_fetch(monkeypatch, {
        ("https", "www.example.com", 443): STALL,
        ("https", "www.example.com", 443, "small"): STALL,
        ("http", "www.example.com", 80): ConnectionRefusedError(61, "Connection refused"),
    })
    v = web.visit("www.example.com")
    assert calls == [("https", "www.example.com", 443), ("https", "www.example.com", 443, "small"), ("http", "www.example.com", 80)]
    assert (v.unreachable, v.chain, v.error) == (False, [], "TLS 握手没完成：超时")


def test_an_alert_is_not_retried_with_a_small_hello(monkeypatch):
    calls = fake_fetch(monkeypatch, {
        ("https", "www.example.com", 443): ssl.SSLError(1, "[SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version"),
        ("http", "www.example.com", 80): ConnectionRefusedError(61, "Connection refused"),
    })
    web.visit("www.example.com")
    assert ("https", "www.example.com", 443, "small") not in calls


def test_real_server_that_ignores_big_hellos(tls):
    """真的起一台这样的服务器：ClientHello 超过 700 字节就不回应（也不断开），小的正常握手。"""
    sizes, held = [], []
    stop = threading.Event()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    srv.settimeout(0.2)

    def run():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                conn.settimeout(2)
                head = conn.recv(5, socket.MSG_PEEK)  # 只偷看 TLS 记录头，不取走：后面还要交给 TLS 处理
                size = int.from_bytes(head[3:5], "big")
                sizes.append(size)
                if size > 700:
                    held.append(conn)
                    continue
                with tls.wrap_socket(conn, server_side=True) as s:
                    s.recv(4096)
                    s.sendall(b"HTTP/1.1 200 OK\r\nServer: old-box\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                conn.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        v = web.visit("127.0.0.1", srv.getsockname()[1], timeout=1.5)
    finally:
        stop.set()
        thread.join()
        for conn in held:
            conn.close()
        srv.close()
    if sizes[0] <= 700:
        pytest.skip(f"这个 Python 默认的 ClientHello 只有 {sizes[0]} 字节，不带后量子密钥，测不了这个现象")
    assert sizes[0] > 700 >= sizes[1]  # 第一次是带后量子密钥的大 ClientHello，第二次换成了小的
    assert (v.small_hello, v.status, v.headers.get("server")) == (True, 200, "old-box")
    assert v.chain and v.tls_version in ("TLSv1.2", "TLSv1.3")


# ---------- 一个域名有好几个地址 ----------

def silent_port():
    """起一个连得上、但从不回 TLS 的端口。返回 (端口, 关掉它的函数)。"""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    return srv.getsockname()[1], srv.close


def as_addresses(monkeypatch, *ports):
    """让域名“解析”成本机的这几个端口，一个端口当作一个地址。"""
    monkeypatch.setattr(web, "_addresses", lambda host, port: [(socket.AF_INET, ("127.0.0.1", p)) for p in ports])


def test_an_address_that_never_answers_is_skipped(serve, monkeypatch):
    # 域名有两个地址：排在前面的连得上、但从不回 TLS，后面那个是正常的服务器。
    # 起因是 www.kuaishou.com：它有 4 个地址，同一个 ClientHello 有时握得上，有时连上了却等不到回应
    good, hits = serve({"/": (200, {"X-Node": "good"})})
    dead, close = silent_port()
    as_addresses(monkeypatch, dead, good)
    try:
        v = web.visit("localhost", good, timeout=1.5)
    finally:
        close()
    assert (v.status, v.headers["x-node"], v.error, v.small_hello) == (200, "good", "", False)
    assert v.address == "127.0.0.1" and v.skipped == ["127.0.0.1"] and len(v.chain) == 1
    assert hits == ["/"]


def test_every_address_silent_is_still_no_answer(monkeypatch):
    first, close_first = silent_port()
    second, close_second = silent_port()
    as_addresses(monkeypatch, first, second)
    try:
        v = web.visit("localhost", first, timeout=1)
    finally:
        close_first()
        close_second()
    assert not v.unreachable and v.error == "TLS 握手没完成：超时" and v.address == "" and v.chain == []


def fake_fetch_at(monkeypatch, answers):
    """answers 按地址给出 _fetch_at 的结果：一个 Page，或者要抛的异常。返回试过的地址列表。"""
    tried = []

    def fetch_at(scheme, host, port, path, timeout, family, sockaddr, small_hello=False, max_tls12=False):
        tried.append(sockaddr[0])
        answer = answers[sockaddr[0]]
        if isinstance(answer, Exception):
            raise answer
        return web.Page(200, {}, "TLSv1.3", [b"der"], sockaddr[0])

    monkeypatch.setattr(web, "_fetch_at", fetch_at)
    monkeypatch.setattr(web, "_addresses", lambda host, port: [(socket.AF_INET, (address, port)) for address in answers])
    return tried


def test_fetch_skips_silent_addresses_and_remembers_them(monkeypatch):
    tried = fake_fetch_at(monkeypatch, {"192.0.2.1": STALL, "192.0.2.2": STALL, "192.0.2.3": True, "192.0.2.4": True})
    page = web._fetch("https", "multi.example", 443, "/", 10.0)
    assert tried == ["192.0.2.1", "192.0.2.2", "192.0.2.3"]
    assert (page.address, page.skipped) == ("192.0.2.3", ("192.0.2.1", "192.0.2.2"))


def test_fetch_gives_up_after_four_silent_addresses(monkeypatch):
    tried = fake_fetch_at(monkeypatch, {f"192.0.2.{n}": STALL for n in range(1, 7)})
    with pytest.raises(web.NoAnswer):
        web._fetch("https", "multi.example", 443, "/", 10.0)
    assert tried == ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]


def test_fetch_reaches_the_fourth_address(monkeypatch):
    tried = fake_fetch_at(monkeypatch, {"192.0.2.1": STALL, "192.0.2.2": STALL, "192.0.2.3": STALL, "192.0.2.4": True})
    page = web._fetch("https", "multi.example", 443, "/", 10.0)
    assert len(tried) == 4 and (page.address, page.skipped) == ("192.0.2.4", ("192.0.2.1", "192.0.2.2", "192.0.2.3"))


def test_fetch_moves_past_an_address_it_cannot_connect_to(monkeypatch):
    # TCP 就连不上的地址（比如这台电脑没有 IPv6）：换下一个，不算“握手没回应”
    tried = fake_fetch_at(monkeypatch, {"2001:db8::1": OSError(65, "No route to host"), "192.0.2.2": True})
    page = web._fetch("https", "multi.example", 443, "/", 10.0)
    assert tried == ["2001:db8::1", "192.0.2.2"] and (page.address, page.skipped) == ("192.0.2.2", ())


def test_fetch_does_not_change_address_after_an_alert(monkeypatch):
    # 回了 alert 是明确的拒绝，不是没回应：不用再试别的地址
    tried = fake_fetch_at(monkeypatch, {"192.0.2.1": ssl.SSLError(1, "[SSL: TLSV1_ALERT_PROTOCOL_VERSION] alert"), "192.0.2.2": True})
    with pytest.raises(ssl.SSLError) as e:
        web._fetch("https", "multi.example", 443, "/", 10.0)
    assert not isinstance(e.value, web.NoAnswer) and tried == ["192.0.2.1"]


@pytest.mark.parametrize(
    "answers, error",
    [
        ({"192.0.2.1": ConnectionRefusedError(61, "Connection refused"), "192.0.2.2": TimeoutError("timed out")}, TimeoutError),
        ({"192.0.2.1": STALL, "192.0.2.2": ConnectionRefusedError(61, "Connection refused")}, web.NoAnswer),
    ],
    ids=["都连不上：报最后一个错", "有一个握手没回应：报没回应"],
)
def test_fetch_error_when_no_address_works(monkeypatch, answers, error):
    fake_fetch_at(monkeypatch, answers)
    with pytest.raises(error):
        web._fetch("https", "multi.example", 443, "/", 10.0)


def test_addresses_are_unique_and_keep_their_order(monkeypatch):
    v4 = lambda ip: (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
    v6 = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", 443, 0, 0))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [v4("192.0.2.2"), v6, v4("192.0.2.1"), v4("192.0.2.2")])
    assert web._addresses("multi.example", 443) == [
        (socket.AF_INET, ("192.0.2.2", 443)), (socket.AF_INET6, ("2001:db8::1", 443, 0, 0)), (socket.AF_INET, ("192.0.2.1", 443)),
    ]


def test_context_connects_to_old_servers_and_can_send_a_small_hello():
    assert web._context().options & ssl.OP_LEGACY_SERVER_CONNECT  # 不支持安全重协商的老服务器也连（实测 www.ccb.com）
    web._context(small_hello=True)  # 能设成只带 P-256


def test_tls_failure_is_not_unreachable(monkeypatch):
    # TCP 连得上，只是 TLS 握手没成（比如服务器协议太旧）：不算连不上，后面还要用 openssl 再试
    fake_fetch(monkeypatch, {
        ("https", "example.com", 443): ssl.SSLError(1, "[SSL: UNSUPPORTED_PROTOCOL] unsupported protocol"),
        ("http", "example.com", 80): ConnectionRefusedError(61, "Connection refused"),
    })
    v = web.visit("example.com")
    assert not v.unreachable and v.error and v.chain == []


@pytest.mark.parametrize(
    "original, other, same",
    [
        ("stanford.edu", "www.stanford.edu", True),
        ("www.stanford.edu", "stanford.edu", True),
        ("stanford.edu", "STANFORD.edu", True),
        ("treasury.gov", "home.treasury.gov", False),  # 别的子域名不算：清单里要直接写主站
        ("weibo.com", "passport.weibo.com", False),
        ("www.jd.com", "corporate.jd.com", False),
        ("www.stanford.edu", "www.www.stanford.edu", False),
        ("stanford.edu", "notstanford.edu", False),
        ("stanford.edu", "stanford.edu.evil.com", False),
        ("stanford.edu", "login.microsoftonline.com", False),
    ],
)
def test_same_site(original, other, same):
    assert web._same_site(original, other) is same


@pytest.mark.parametrize(
    "headers, cname, cdn",
    [
        ({"cf-ray": "a651abf22b0f5336-EWR", "server": "cloudflare"}, "", "Cloudflare"),
        ({"x-amz-cf-id": "abc", "via": "1.1 x.cloudfront.net (CloudFront)"}, "", "CloudFront"),
        ({"server": "AkamaiGHost"}, "", "Akamai"),
        ({"server-timing": "ak_p; desc=\"1_2_3\";dur=1"}, "", "Akamai"),
        ({"x-served-by": "cache-ewr-kewr1740030-EWR"}, "", "Fastly"),
        ({"server": "gws"}, "", "Google"),
        ({"x-azure-ref": "20261209T0000Z"}, "", "Azure"),
        ({"eagleid": "abc"}, "", "Alibaba Cloud"),
        ({"server": "nginx"}, "e9566.dscb.akamaiedge.net", "Akamai"),
        # 下面几条是实测到的名字。DNS 和响应头说法不一样时听 DNS 的：响应头可能是后面一层源站留下的
        ({"server": "WebServer", "x-amz-cf-id": "abc", "x-cache": "Miss from cloudfront"}, "e17133.x.akamaiedge.net", "Akamai"),
        ({"server": "nginx"}, "harvard-edu.go-vip.net", "WordPress VIP"),
        ({"server": "Netlify"}, "stanford.netlifyglobalcdn.com", "Netlify"),
        ({"server": "Netlify"}, "", "Netlify"),
        ({"server": "tRPC-Gateway"}, "www.qq.com.eo.dnse2.com", "Tencent Cloud"),
        ({"server": "BWS/1.1"}, "www.wshifen.com", "Baidu"),
        ({"server": "Tengine"}, "www.163.com.w.kunluncan.com", "Alibaba Cloud"),
        ({"server": "jfe"}, "corporate.jd.com.wscdns.com", "Wangsu"),
        ({"server": "awselb/2.0"}, "www-prod-123.us-west-2.elb.amazonaws.com", "AWS"),
        ({"server": "awselb/2.0"}, "", "AWS"),
        ({}, "star-mini.c10r.facebook.com", "Meta"),
        ({}, "mmx-ds.cdn.whatsapp.net", "Meta"),
        ({"server": "Microsoft-HTTPAPI/2.0"}, "shed.outlook.acdc.tm.svc.cloud.microsoft", "Azure"),
        ({"server": "Tengine"}, "overseas-gateway.1688.com.gds.alibabadns.com", "Alibaba Cloud"),
        ({}, "www.zju.edu.cn.queniusa.com", "Alibaba Cloud"),
        ({}, "zclfg-pro.v.bsgslb.cn", "Baishan Cloud"),
        ({}, "ce5c4cf757a9a3e1.cname.365cyd.cn", "Knownsec"),
        ({"server": "github.com"}, "", ""),
        ({"server": "nginx/1.12.2", "via": "1.1 varnish-v4"}, "", ""),  # 自己搭的 Varnish，不是 Fastly
        ({"server": "nginx"}, "d111111abcdef8.cloudfront.net.", "CloudFront"),
        ({"server": "BWS/1.1"}, "www.a.shifen.com", "Baidu"),
        ({"server": "nginx"}, "www.example.edu", ""),
        ({}, "", ""),
    ],
)
def test_detect_cdn(headers, cname, cdn):
    assert web.detect_cdn(headers, cname) == cdn
