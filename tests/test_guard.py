"""检测服务的安全检查（pqready/guard.py）：只检测公网上的网站。

不联网：域名解析和连接都换成假的，看的是“哪些地址会被拿去连”。
"""

import socket
import ssl

import pytest

from pqready import cert, guard, probe, scan, web
from pqready.guard import Refused, clean_host, is_public, public_only
from pqready.probe import HandshakeResult

V4, V6 = socket.AF_INET, socket.AF_INET6


def at(*addresses, port=443):
    return [(V6 if ":" in a else V4, (a, port)) for a in addresses]


# ---------- 哪些地址算公网 ----------

@pytest.mark.parametrize("address", [
    "8.8.8.8", "1.1.1.1", "93.184.216.34", "11.0.0.1", "223.255.255.255",
    # 紧挨着被拦的地址段两边
    "9.255.255.255", "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.0", "169.253.255.255", "169.255.0.0",
    "172.15.255.255", "172.32.0.0", "192.0.1.1", "192.0.3.1", "192.167.255.255", "192.169.0.0", "198.17.255.255",
    "198.20.0.0", "168.63.129.15", "168.63.129.17",
    "2606:4700:4700::1111", "2a00:1450:4001:81b::200e", "2620:fe::fe", "2400:3200::1", "2001:200::1", "2003::1",
])
def test_public_addresses(address):
    assert is_public(address)


@pytest.mark.parametrize("address", [
    # 本机、内网、链路本地
    "127.0.0.1", "127.255.255.254", "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.255",
    "169.254.0.1", "0.0.0.0", "0.1.2.3",
    # 云平台内部：元数据服务、Azure 的平台服务、运营商内部段（阿里云元数据）
    "169.254.169.254", "168.63.129.16", "100.64.0.1", "100.100.100.200", "100.127.255.255",
    # 文档示例、测试、保留、组播、广播
    "192.0.2.1", "198.51.100.1", "203.0.113.5", "198.18.0.1", "198.19.255.255", "192.0.0.8", "192.88.99.1",
    "224.0.0.1", "239.255.255.250", "240.0.0.1", "255.255.255.255",
    # IPv6：本机、没指定、链路本地、内网、组播
    "::1", "::", "fe80::1", "fe80::1%eth0", "fc00::1", "fd00:ec2::254", "fdff:ffff::1", "fec0::1", "ff02::1", "ff0e::1",
    # IPv6 里嵌着 IPv4 地址的几种写法：嵌的是公网地址也不放行
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:8.8.8.8", "::7f00:1", "::808:808", "64:ff9b::7f00:1", "64:ff9b::808:808",
    "64:ff9b:1::1", "2002:7f00:1::1", "2002:a00:1::1", "2002:808:808::1",
    # IPv6 的文档示例、协议保留、丢弃用
    "2001:db8::1", "2001::1", "2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:2::1", "2001:20::1", "3fff::1", "100::1",
    "4000::1", "8000::1",
    # 不是地址
    "", "example.com", "8.8.8.8.8", "8.8.8", "256.1.1.1", "8.8.8.8:443", "1.2.3.4/24", " 8.8.8.8", None, 8,
])
def test_addresses_that_are_not_public(address):
    assert not is_public(address)


# ---------- 用户输入的是不是一个公网域名 ----------

@pytest.mark.parametrize("text, host", [
    ("example.com", "example.com"),
    ("  Example.COM  ", "example.com"),
    ("https://example.com/path?x=1#y", "example.com"),
    ("http://example.com", "example.com"),
    ("example.com:8443", "example.com"),
    ("https://user:secret@www.example.com:443/", "www.example.com"),
    ("example.com.", "example.com"),
    ("example.com\n", "example.com"),  # 两头的空白和换行会去掉
    ("sub.a-b.example.co.uk", "sub.a-b.example.co.uk"),
    ("例子.中国", "xn--fsqu00a.xn--fiqs8s"),
    ("www.xn--fsqu00a.xn--fiqs8s", "www.xn--fsqu00a.xn--fiqs8s"),
    ("a.io", "a.io"),
    ("x" * 63 + ".com", "x" * 63 + ".com"),
])
def test_what_people_type_becomes_a_host(text, host):
    assert clean_host(text) == host
    assert guard.is_host(host)


@pytest.mark.parametrize("text", [
    "", "   ", "example", "localhost", "com", ".com", "example.c", "example.123",
    # IP 地址，各种写法
    "127.0.0.1", "http://10.0.0.1/", "8.8.8.8", "[::1]", "https://[2606:4700::1111]/", "2130706433", "0x7f.1", "127.1",
    # 内网和保留的后缀
    "printer.local", "db.internal", "nas.lan", "router.home", "x.corp", "x.test", "x.example", "x.invalid", "abc.onion",
    "1.0.0.127.in-addr.arpa", "metadata.google.internal", "foo.localhost", "a.localdomain", "a.intranet",
    # 写法不对
    "a b.com", "exa_mple.com", "-bad.com", "bad-.com", "a..com", "example.com..", "exam ple.com", "example.com:99999",
    "example.com:abc", "x" * 64 + ".com", "a." * 127 + "com", "example.com/" + "a" * 300, "ex\tample.com", "exam\nple.com",
    "http://", "https://:443", "javascript:alert(1)", "//example", "example。com@evil",
    None, 5, ["example.com"], b"example.com",
])
def test_what_is_not_a_public_domain(text):
    assert clean_host(text) is None


def test_host_rule_does_not_accept_what_clean_host_would_have_rewritten():
    """is_host() 只认已经整理好的写法：大写、带点、带端口的都不认。"""
    for host in ("Example.com", "example.com.", "example.com:443", "https://example.com", " example.com", "例子.中国", "", None, 5):
        assert not guard.is_host(host)


# ---------- 一次连接放不放行 ----------

def test_public_addresses_pass_and_keep_their_order():
    found = at("93.184.216.34", "2606:2800:220:1::1", "8.8.4.4")
    assert public_only("example.com", 443, found) == found
    assert public_only("example.com", 80, found) == found
    assert public_only("example.com", 443, []) == []


@pytest.mark.parametrize("addresses", [
    ["10.0.0.5"], ["127.0.0.1"], ["169.254.169.254"], ["::1"], ["168.63.129.16"],
    ["93.184.216.34", "10.0.0.5"],  # 一个公网的后面跟一个内网的
    ["10.0.0.5", "93.184.216.34"],
    ["93.184.216.34", "fd00::1"],
    ["93.184.216.34", "8.8.8.8", "8.8.4.4", "1.1.1.1", "192.168.1.1"],  # 内网的排在“最多试几个”之后也不行
])
def test_any_private_address_refuses_the_whole_host(addresses):
    with pytest.raises(Refused) as e:
        public_only("example.com", 443, at(*addresses))
    assert e.value.reason == "address"


@pytest.mark.parametrize("port", [8443, 22, 6379, 8080, 0, 65535])
def test_only_ports_443_and_80(port):
    with pytest.raises(Refused) as e:
        public_only("example.com", port, at("93.184.216.34", port=port))
    assert e.value.reason == "port"


@pytest.mark.parametrize("host", ["localhost", "10.0.0.5", "printer.local", "Example.com", "example.com:443", ""])
def test_the_name_is_checked_too(host):
    with pytest.raises(Refused) as e:
        public_only(host, 443, at("93.184.216.34"))
    assert e.value.reason == "host"


def test_only_a_few_addresses_of_each_family_are_tried():
    v4 = [f"93.184.216.{n}" for n in range(1, 6)]
    v6 = [f"2606:2800:220:1::{n}" for n in range(1, 6)]
    mixed = at(v6[0], v4[0], v6[1], v4[1], v6[2], v4[2], v6[3], v4[3], v6[4], v4[4])
    kept = [sockaddr[0] for _, sockaddr in public_only("example.com", 443, mixed)]
    assert kept == [v6[0], v4[0], v6[1], v4[1], v6[2], v4[2]]
    # 前面全是 IPv6 也轮得到 IPv4（服务器上没有 IPv6 出口时，IPv6 地址一个都连不上）
    kept = [sockaddr[0] for _, sockaddr in public_only("example.com", 443, at(*v6, *v4))]
    assert kept == v6[:3] + v4[:3]


def test_refused_is_not_a_connection_error():
    """web.visit() 把 OSError 当成“这一跳没连上”接着试别的；Refused 不能被它接住。"""
    assert not issubclass(Refused, OSError)
    assert not issubclass(Refused, ssl.SSLError)


# ---------- 接到访问首页那一步上 ----------

class Net:
    """假的网络：dns 是 {域名: [地址]}（也可以是每次解析依次给出的列表），pages 是 {(协议, 域名, 端口): 回应}。

    回应是 (状态码, 响应头) 或者要抛的异常。connections 记下真的去连了哪些 (地址, 端口)。
    """

    def __init__(self, monkeypatch, dns, pages):
        self.dns, self.pages, self.connections, self.lookups = dns, pages, [], []
        monkeypatch.setattr(web, "_addresses", self.addresses)
        monkeypatch.setattr(web, "_fetch_at", self.fetch_at)
        monkeypatch.setattr(web, "_cname", lambda host: host)

    def addresses(self, host, port):
        self.lookups.append(host)
        answer = self.dns.get(host)
        if answer is None:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        if answer and isinstance(answer[0], list):  # 每次解析给出不同的答案
            answer = answer.pop(0) if len(answer) > 1 else answer[0]
        return at(*answer, port=port)

    def fetch_at(self, scheme, host, port, path, timeout, family, sockaddr, small_hello=False, max_tls12=False):
        self.connections.append((sockaddr[0], port))
        answer = self.pages[(scheme, host, port)]
        if isinstance(answer, Exception):
            raise answer
        status, headers = answer
        https = scheme == "https"
        return web.Page(status, headers, "TLSv1.3" if https else "", [b"der"] if https else [], sockaddr[0])


def test_a_public_site_is_visited_as_before(monkeypatch):
    net = Net(monkeypatch, {"example.com": ["93.184.216.34"]}, {("https", "example.com", 443): (200, {})})
    v = web.visit("example.com", guard=public_only)
    assert (v.host, v.address, v.tls_version) == ("example.com", "93.184.216.34", "TLSv1.3")
    assert net.connections == [("93.184.216.34", 443)]


def test_a_name_pointing_inside_is_refused_before_any_connection(monkeypatch):
    net = Net(monkeypatch, {"evil.example.org": ["10.0.0.5"]}, {})
    with pytest.raises(Refused) as e:
        web.visit("evil.example.org", guard=public_only)
    assert e.value.reason == "address" and net.connections == []


def test_without_the_guard_nothing_is_checked(monkeypatch):
    """批量扫描不带 guard：行为和以前一样（清单是自己写的，可以有本地测试服务器）。"""
    net = Net(monkeypatch, {"intranet.example.org": ["10.0.0.5"]}, {("https", "intranet.example.org", 443): (200, {})})
    assert web.visit("intranet.example.org").address == "10.0.0.5"
    assert net.connections == [("10.0.0.5", 443)]


def test_a_redirect_to_www_is_checked_again(monkeypatch):
    """X 在公网，它把人带去的 www.X 却指向内网：到第二跳就拒绝，内网地址一次都没连。"""
    net = Net(monkeypatch,
              {"example.org": ["93.184.216.34"], "www.example.org": ["192.168.1.10"]},
              {("https", "example.org", 443): (301, {"location": "https://www.example.org/"})})
    with pytest.raises(Refused) as e:
        web.visit("example.org", guard=public_only)
    assert e.value.reason == "address"
    assert net.connections == [("93.184.216.34", 443)]


def test_a_redirect_to_another_port_is_refused(monkeypatch):
    net = Net(monkeypatch,
              {"example.org": ["93.184.216.34"], "www.example.org": ["93.184.216.35"]},
              {("https", "example.org", 443): (302, {"location": "https://www.example.org:6379/"})})
    with pytest.raises(Refused) as e:
        web.visit("example.org", guard=public_only)
    assert e.value.reason == "port"
    assert net.connections == [("93.184.216.34", 443)]


def test_port_80_is_only_reached_at_public_addresses(monkeypatch):
    """443 连不上时会去看 80 端口往哪儿跳：这一步也只连核对过的地址。"""
    net = Net(monkeypatch,
              {"example.org": ["93.184.216.34"], "www.example.org": ["93.184.216.35"]},
              {("https", "example.org", 443): ConnectionRefusedError(), ("http", "example.org", 80): (301, {"location": "https://www.example.org/"}),
               ("https", "www.example.org", 443): (200, {})})
    v = web.visit("example.org", guard=public_only)
    assert (v.host, v.address) == ("www.example.org", "93.184.216.35")
    assert net.connections == [("93.184.216.34", 443), ("93.184.216.34", 80), ("93.184.216.35", 443)]


def test_the_www_fallback_is_checked_too(monkeypatch):
    """X 没有地址记录时会去试 www.X：它指向内网的话照样拒绝。"""
    net = Net(monkeypatch, {"www.example.org": ["127.0.0.1"]}, {})
    with pytest.raises(Refused):
        web.visit("example.org", guard=public_only)
    assert net.lookups == ["example.org", "www.example.org"] and net.connections == []


def test_changing_the_answer_between_lookups_does_not_help(monkeypatch):
    """域名第一次解析给公网地址、第二次给内网地址（DNS 重绑定）：连的永远是刚核对过的那一批地址。"""
    net = Net(monkeypatch,
              {"rebind.example.org": [["93.184.216.34"], ["127.0.0.1"]], "www.rebind.example.org": ["93.184.216.35"]},
              {("https", "rebind.example.org", 443): (301, {"location": "https://www.rebind.example.org/"}),
               ("https", "www.rebind.example.org", 443): (301, {"location": "https://rebind.example.org/next"})})
    with pytest.raises(Refused):
        web.visit("rebind.example.org", guard=public_only)
    assert ("127.0.0.1", 443) not in net.connections
    assert net.connections == [("93.184.216.34", 443), ("93.184.216.35", 443)]


def test_the_guard_decides_which_addresses_are_tried(monkeypatch):
    seen = []

    def first_only(host, port, addresses):
        seen.append((host, port, [sockaddr[0] for _, sockaddr in addresses]))
        return addresses[:1]

    net = Net(monkeypatch, {"multi.example.org": ["93.184.216.1", "93.184.216.2"]},
              {("https", "multi.example.org", 443): web.NoAnswer(1, "TLS 握手没完成：超时")})
    with pytest.raises(web.NoAnswer):
        web._fetch("https", "multi.example.org", 443, "/", 10.0, guard=first_only)
    assert seen == [("multi.example.org", 443, ["93.184.216.1", "93.184.216.2"])]
    assert net.connections == [("93.184.216.1", 443)]


# ---------- 接到整次检测上 ----------

OK = HandshakeResult(True, group="X25519MLKEM768", sig="ecdsa_secp256r1_sha256")


def fake_scan(monkeypatch, visits):
    """换上假的访问和握手，返回 (访问时收到的参数, 握手连的地址)。visits 依次给出每次访问的结果。"""
    visit_calls, handshakes, sleeps = [], [], []
    queue = list(visits)

    def visit(host, port=443, timeout=10.0, **extra):
        visit_calls.append(extra)
        return queue.pop(0)

    def handshake(host, port=443, address=None):
        handshakes.append(address)
        return OK

    monkeypatch.setattr(web, "visit", visit)
    monkeypatch.setattr(cert, "parse_der", lambda der: cert.CertInfo("EC", 256, "secp256r1", *_validity(), "CN=Test CA"))
    monkeypatch.setattr(cert, "chain_keys", lambda ders: "EC 256")
    for name in ("supports_tls13", "supports_tls13_classic", "supports_pq_kex"):
        monkeypatch.setattr(probe, name, handshake)
    monkeypatch.setattr(scan.time, "sleep", sleeps.append)
    return visit_calls, handshakes, sleeps


def _validity():
    from datetime import datetime, timedelta, timezone
    start = datetime.now(timezone.utc) - timedelta(days=10)
    return start, start + timedelta(days=90, seconds=-1)


def good_visit(address="93.184.216.34"):
    return web.Visit(host="example.com", tls_version="TLSv1.3", chain=[b"leaf"], status=200, cname="example.com", address=address)


def test_scan_hands_the_guard_to_the_visit_and_pins_every_handshake(monkeypatch):
    visit_calls, handshakes, _ = fake_scan(monkeypatch, [good_visit()])
    row = scan.scan_one("example.com", guard=public_only)
    assert visit_calls == [{"guard": public_only}]
    assert handshakes and set(handshakes) == {"93.184.216.34"}
    assert (row["grade"], row["pq_kex"], row["ip"]) == ("A", True, "93.184.216.34")


def test_scan_without_the_guard_calls_the_visit_as_before(monkeypatch):
    visit_calls, _, _ = fake_scan(monkeypatch, [good_visit()])
    scan.scan_one("example.com")
    assert visit_calls == [{}]


def test_scan_with_the_guard_never_lets_openssl_resolve_the_name(monkeypatch):
    """访问结果里没有地址的话，握手命令会带着域名去连，OpenSSL 自己解析：有 guard 时这种情况直接报错。"""
    _, handshakes, _ = fake_scan(monkeypatch, [good_visit(address="")])
    with pytest.raises(RuntimeError):
        scan.scan_one("example.com", guard=public_only)
    assert handshakes == []


def test_scan_can_skip_the_retry(monkeypatch):
    down = web.Visit(host="example.com", error="超时", unreachable=True)
    visit_calls, _, sleeps = fake_scan(monkeypatch, [down, good_visit()])
    row = scan.scan_one("example.com", guard=public_only, retry=False)
    assert len(visit_calls) == 1 and sleeps == []
    assert row["score"] == "" and row["error"].startswith("连不上")

    visit_calls, _, sleeps = fake_scan(monkeypatch, [down, good_visit()])
    row = scan.scan_one("example.com")
    assert len(visit_calls) == 2 and sleeps == [scan.RETRY_WAIT] and row["grade"] == "A"


def test_refusal_passes_through_the_whole_scan(monkeypatch):
    Net(monkeypatch, {"evil.example.org": ["169.254.169.254"]}, {})
    monkeypatch.setattr(probe, "supports_tls13", lambda *a, **k: pytest.fail("不该开始握手"))
    with pytest.raises(Refused):
        scan.scan_one("evil.example.org", guard=public_only, retry=False)
