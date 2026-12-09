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

    def fetch(scheme, host, port, path, timeout):
        calls.append((scheme, host, port))
        answer = answers[(scheme, host, port)]
        if isinstance(answer, Exception):
            raise answer
        return answer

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
    fake_fetch(monkeypatch, {
        ("https", "example.com", 443): socket.gaierror(8, "nodename nor servname provided, or not known"),
        ("http", "example.com", 80): socket.gaierror(8, "nodename nor servname provided, or not known"),
    })
    v = web.visit("example.com")
    assert (v.host, v.unreachable, v.error) == ("example.com", True, "域名解析失败")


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
