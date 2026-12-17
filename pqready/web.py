"""像浏览器一样访问一次首页：找到访问者最后落在的主机，顺便拿到证书链、协议版本和响应头。

很多网站的根域名（比如 stanford.edu）会把人跳转到主站（www.stanford.edu），
两边常常是不同的服务器。这里跟着跳转走，但只在 X 和 www.X 之间跟。
"""

from __future__ import annotations

import http.client
import socket
import ssl
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

UA = "pq-ready/0.3 (TLS readiness survey; student project)"
MAX_HOPS = 5  # 最多跟几次跳转
REDIRECTS = (301, 302, 303, 307, 308)


@dataclass
class Visit:
    host: str  # 最后落在的主机："名字"，端口不是 443 时是 "名字:端口"
    tls_version: str = ""  # 这次连接协商出的协议版本，如 TLSv1.3
    chain: list[bytes] = field(default_factory=list)  # 服务器发来的证书链（DER），第一张是网站自己的
    headers: dict[str, str] = field(default_factory=dict)  # 最后一跳的响应头，键都是小写
    cname: str = ""  # DNS 最终指向的名字，用来认 CDN
    redirect: str = ""  # 首页还想把人带去的另一个主机名（不是 X 和 www.X 的关系，没跟过去）
    status: int = 0  # 最后一跳的 HTTP 状态码；0 是 TLS 连上了但没等到 HTTP 回应
    small_hello: bool = False  # 默认的 ClientHello 得不到回应，换成只带传统组的小 ClientHello 才握上手
    address: str = ""  # 这次握手实际连的那个 IP 地址（一个域名常有好几个）
    skipped: list[str] = field(default_factory=list)  # 排在它前面、握手没回应而被跳过的地址
    error: str = ""  # 没拿到证书时的原因
    unreachable: bool = False  # 443 端口根本连不上


@dataclass
class Page:
    """一次请求的结果。"""

    status: int  # HTTP 状态码；0 是 TLS 连上了但没等到 HTTP 回应
    headers: dict[str, str]  # 响应头，键都是小写
    version: str = ""  # TLS 版本，http 时是空的
    chain: list[bytes] = field(default_factory=list)  # 证书链（DER）
    address: str = ""  # 实际连的 IP 地址
    skipped: tuple[str, ...] = ()  # 排在前面、握手没回应而被跳过的地址


def why(e: Exception) -> str:
    """把连接异常翻译成一句原因。"""
    if isinstance(e, ssl.SSLError):
        return str(getattr(e, "reason", None) or e.strerror or e)
    if isinstance(e, socket.gaierror):
        return "域名解析失败"
    if isinstance(e, TimeoutError):
        return "超时"
    if isinstance(e, ConnectionRefusedError):
        return "拒绝连接"
    if isinstance(e, ConnectionResetError):
        return "连接被重置"
    return getattr(e, "strerror", None) or str(e) or type(e).__name__


def _name(host: str, port: int) -> str:
    return host if port == 443 else f"{host}:{port}"


def _same_site(original: str, other: str) -> bool:
    """other 和 original 是不是同一个网站：主机名一模一样，或者只差开头的 www.。

    别的子域名不算。实测 weibo.com 会把没登录的人临时带去 passport.weibo.com，
    www.jd.com 会把海外访问者带去 corporate.jd.com：那是另一台服务器上的另一个服务，
    跟过去测到的就不是清单里写的那个网站了。
    """
    return original.lower().removeprefix("www.") == other.lower().removeprefix("www.")


# 常见的两段式后缀：yahoo.co.jp、sina.com.cn 这样的三段域名也是“不带 www 的域名”
_TWO_PART_SUFFIXES = {
    "co.uk", "ac.uk", "gov.uk", "org.uk", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.cn", "net.cn", "org.cn", "edu.cn", "gov.cn", "com.hk", "com.tw", "co.kr", "co.in",
    "com.au", "com.br", "com.mx", "com.sg", "com.tr",
}


def _is_bare(host: str) -> bool:
    """host 是不是一个不带 www 的域名本身（stanford.edu、yahoo.co.jp），而不是它下面的某个子域名。"""
    labels = host.split(".")
    if host.replace(".", "").isdigit() or ":" in host:  # IP 地址
        return False
    return len(labels) == 2 or (len(labels) == 3 and ".".join(labels[1:]) in _TWO_PART_SUFFIXES)


def _chain(sock) -> list[bytes]:
    get = getattr(sock, "get_unverified_chain", None)  # Python 3.13 起才有；更早的版本只能拿到第一张
    if get:
        return [bytes(c) for c in get() or []]
    der = sock.getpeercert(binary_form=True)
    return [der] if der else []


class NoAnswer(ssl.SSLError):
    """TLS 握手阶段对方没有正常回应：超时，或者直接断开。和回一个 alert 明确拒绝不是一回事。"""


def _context(small_hello: bool = False, max_tls12: bool = False) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False  # 只是测量，不校验证书
    ctx.verify_mode = ssl.CERT_NONE
    # 很老的服务器不支持安全重协商（RFC 5746）。OpenSSL 3 默认不连，浏览器照连。实测 www.ccb.com
    ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
    if small_hello:
        ctx.set_ecdh_curve("prime256v1")  # ClientHello 里只留一个传统组，不带后量子密钥，一个包就能装下
    if max_tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2  # 只给自检排查用：ClientHello 里不提 TLS 1.3
    return ctx


MAX_STALLED = 4  # 一个域名有这么多个地址握手都没回应，就不再试了（每个都要等到超时）


def _addresses(host: str, port: int) -> list[tuple]:
    """这个域名的全部地址，按系统给的顺序，去掉重复的。每一项是 (地址族, 连接用的地址)。"""
    found: dict[tuple, int] = {}
    for family, _, _, _, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        found.setdefault(sockaddr, family)
    return [(family, sockaddr) for sockaddr, family in found.items()]


def _fetch_at(scheme: str, host: str, port: int, path: str, timeout: float, family: int, sockaddr: tuple,
              small_hello: bool = False, max_tls12: bool = False) -> Page:
    """连指定的那个地址，发一个 GET，只读响应头。

    TCP 连不上抛普通的 OSError；TCP 连上了但 TLS 握手没成，抛 ssl.SSLError（对方没回应时是 NoAnswer）。
    TLS 连上了但没等到 HTTP 回应，状态码是 0。
    """
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(sockaddr)
        version, chain = "", []
        if scheme == "https":
            try:
                sock = _context(small_hello, max_tls12).wrap_socket(sock, server_hostname=host)
            except ssl.SSLEOFError as e:
                raise NoAnswer(1, "TLS 握手没完成：对方断开了连接") from e
            except ssl.SSLError:
                raise
            except OSError as e:  # 握手阶段超时或被断开：服务器是连得上的
                raise NoAnswer(1, f"TLS 握手没完成：{why(e)}") from e
            version = sock.version() or ""
            chain = _chain(sock)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.sock = sock  # 用已经连好的这条连接发请求
        try:
            conn.request("GET", path, headers={"User-Agent": UA, "Accept": "*/*", "Connection": "close"})
            resp = conn.getresponse()
            headers: dict[str, str] = {}
            for key, value in resp.getheaders():
                key = key.lower()
                headers[key] = f"{headers[key]}, {value}" if key in headers else value
            return Page(resp.status, headers, version, chain, sockaddr[0])
        except (OSError, http.client.HTTPException):
            if scheme != "https":
                raise
            return Page(0, {}, version, chain, sockaddr[0])  # TLS 连上了但没等到 HTTP 回应：证书照样能用
    finally:
        sock.close()


def _fetch(scheme: str, host: str, port: int, path: str, timeout: float, small_hello: bool = False, max_tls12: bool = False,
           guard=None) -> Page:
    """发一个 GET，只读响应头。一个域名有好几个地址时按顺序试，返回第一个连得上、握得上手的。

    - 某个地址 TCP 就连不上：换下一个（系统自带的连接函数也是这么做的）。
    - 某个地址 TCP 连上了但 TLS 握手没回应：也换下一个，并记在 skipped 里。
      实测 www.kuaishou.com：域名有 4 个地址，同一个 ClientHello 有时握得上，有时连上了却等不到回应。
    - 对方回了 alert 明确拒绝：直接抛 ssl.SSLError，不换地址。
    全部地址都不行：有握手没回应的就抛 NoAnswer，否则抛最后一个连接错误。

    guard 是检测服务用的安全检查（见 guard.py）：解析出的地址先交给它核对，它返回真正可以去连的那些；
    不允许连的，它会抛异常，这里不接。
    """
    skipped: list[str] = []
    no_answer: NoAnswer | None = None
    last: OSError | None = None
    addresses = _addresses(host, port)
    if guard is not None:
        addresses = guard(host, port, addresses)
    for family, sockaddr in addresses:
        try:
            page = _fetch_at(scheme, host, port, path, timeout, family, sockaddr, small_hello, max_tls12)
        except NoAnswer as e:
            no_answer = no_answer or e
            skipped.append(sockaddr[0])
            if len(skipped) >= MAX_STALLED:
                break
        except ssl.SSLError:
            raise
        except OSError as e:
            last = e
        else:
            page.skipped = tuple(skipped)
            return page
    raise no_answer or last or OSError(f"{host} 没有可用的地址")


def _cname(host: str) -> str:
    try:
        info = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)
        return (info[0][3] or "").rstrip(".").lower()
    except OSError:
        return ""


def visit(host: str, port: int = 443, timeout: float = 10.0, guard=None) -> Visit:
    """访问 https://host/，在 X 和 www.X 之间找到主站，返回最后一个 TLS 握手成功的主机。

    - X 跳到 www.X（或者反过来）：跟过去。跳去别的主机名：不跟，记在 redirect 里。
    - X 解析不了，或者 X 既不给页面也不跳转（没有 HTTP 回应、4xx、5xx）：看一眼 www.X。
      www.X 能正常给出页面，主站就是它；它也不行、或者只是跳回 X，就还是 X。
    - 握手时对方不回应：先换这个域名的其他地址（见 _fetch），都不行再换成只带传统组的小 ClientHello 试一次（small_hello）。

    guard：检测服务用的安全检查，每一跳连接之前都会过一遍（见 _fetch 和 guard.py）。它抛的异常这里不接，整次访问作废。
    """
    checked = {"guard": guard} if guard is not None else {}
    host = host.lower()
    bare = port == 443 and _is_bare(host)  # 清单里写的是不带 www 的域名
    result: Visit | None = None
    first_error: Exception | None = None
    elsewhere = ""  # 跳转想去、但没跟过去的另一个主机名
    small = False  # 这个网站是不是要用小 ClientHello 才握得上手
    probing: Visit | None = None  # 正在试探 www.X 时，这里放着 X 的访问结果
    tried_www = False
    scheme, h, p, path = "https", host, port, "/"
    seen = set()
    hops = 0  # 跟了几次跳转
    for _ in range(4 * MAX_HOPS):  # 保险用的上限：重试和试探都算上也到不了这么多次
        if (scheme, h, p, path, small) in seen:  # 跳转绕回来了
            break
        seen.add((scheme, h, p, path, small))
        try:
            page = _fetch(scheme, h, p, path, timeout, small, **checked)
        except (OSError, http.client.HTTPException) as e:
            if isinstance(e, NoAnswer) and not small:
                small = True  # 对方不回应：可能是处理不了带后量子密钥的大 ClientHello，换小的重试这一跳
                first_error = first_error or e
                continue
            if probing is not None:  # 试探 www.X 没成：就测 X
                break
            first_error = first_error or e
            if isinstance(e, socket.gaierror) and bare and h == host and not tried_www:
                tried_www, h = True, "www." + host  # X 没有地址记录（实测 bop.gov）：主站在 www.X
                continue
            if scheme == "https" and h == host and p == 443 and not result:
                scheme, p, small = "http", 80, False  # X 的 443 不通：看看 80 端口会不会把人带到主站
                continue
            break

        status, headers = page.status, page.headers
        location = headers.get("location") if status in REDIRECTS else None
        nxt = nxt_port = None
        if location:
            default = 443 if scheme == "https" else 80
            here = f"{scheme}://{h if p == default else f'{h}:{p}'}{path}"
            try:
                nxt = urlsplit(urljoin(here, location))
                nxt_port = nxt.port
            except ValueError:  # Location 写得不成样子（比如端口不是数字）
                nxt = None
            if nxt is not None and (nxt.scheme not in ("http", "https") or not nxt.hostname):
                nxt = None
        no_page = status == 0 or status >= 400

        if probing is not None:
            # 试探 www.X 的结果：它也不给页面、或者只是把人送回 X，主站就还是 X
            if no_page or (nxt is not None and nxt.hostname.lower() == host):
                break
            probing = None
        if scheme == "https":
            result = Visit(host=_name(h, p), tls_version=page.version, chain=page.chain, headers=headers, status=status,
                           small_hello=small, address=page.address, skipped=list(page.skipped))

        if nxt is None:
            if no_page and bare and scheme == "https" and h == host and not tried_www:
                tried_www, probing = True, result  # X 没给页面也没跳转：试探 www.X
                scheme, h, p, path, small = "https", "www." + host, 443, "/", False
                continue
            break
        if not _same_site(host, nxt.hostname):
            elsewhere = nxt.hostname.lower()  # 跳去了别的主机：不跟，只记下来
            break
        hops += 1
        if hops > MAX_HOPS:
            break
        if nxt.hostname.lower() != h:
            small = False  # 换了一台主机：重新从默认的 ClientHello 试起
        scheme, h = nxt.scheme, nxt.hostname.lower()
        p = nxt_port or (443 if scheme == "https" else 80)
        path = (nxt.path or "/") + (f"?{nxt.query}" if nxt.query else "")

    if probing is not None:
        result = probing
    if result is None:
        tcp_level = first_error is not None and not isinstance(first_error, ssl.SSLError)
        return Visit(
            host=_name(host, port),
            error=why(first_error) if first_error else "没有拿到证书",
            unreachable=tcp_level,
            redirect=elsewhere,
        )
    result.cname = _cname(result.host.split(":")[0])
    result.redirect = elsewhere
    return result


# ---------- 认 CDN 或托管平台 ----------

# DNS 最终指向的名字以这些结尾，握手的对方就是它
_CDN_BY_NAME = [
    ("Akamai", (".akamaiedge.net", ".edgekey.net", ".edgesuite.net", ".akamai.net", ".akamaized.net", ".akamaihd.net")),
    ("Cloudflare", (".cloudflare.net", ".cloudflare.com")),
    ("CloudFront", (".cloudfront.net",)),
    ("Fastly", (".fastly.net", ".fastlylb.net")),
    ("Azure", (".azureedge.net", ".azurefd.net", ".msedge.net", ".t-msedge.net", ".azurewebsites.net", ".trafficmanager.net", ".cloudapp.azure.com", ".svc.cloud.microsoft")),
    ("Google", (".googlehosted.com", ".ghs.google.com")),
    ("Meta", (".c10r.facebook.com", ".c10r.instagram.com", ".cdn.whatsapp.net", ".fbcdn.net")),
    ("AWS", (".elb.amazonaws.com", ".awsglobalaccelerator.com")),
    ("Imperva", (".incapdns.net", ".impervadns.net")),
    ("Edgio", (".edgecastcdn.net", ".llnwd.net", ".edgio.net")),
    ("WordPress VIP", (".go-vip.net", ".go-vip.co")),
    ("Netlify", (".netlifyglobalcdn.com", ".netlify.app", ".netlify.com")),
    ("Vercel", (".vercel-dns.com", ".vercel.app")),
    ("Alibaba Cloud", (".alikunlun.com", ".alicdn.com", ".tbcache.com", ".cdngslb.com", ".alibabadns.com")),
    ("Tencent Cloud", (".dnsv1.com", ".dnsv1.com.cn", ".tcdn.qq.com", ".cdntip.com", ".qcloudcdn.com")),
    ("Wangsu", (".wscdns.com", ".wsglb0.com", ".wsdvs.com", ".cdn20.com", ".lxdns.com")),
    ("Baidu", (".bdydns.com", ".jomodns.com", ".shifen.com", ".wshifen.com", ".yunjiasu-cdn.net")),
    ("Huawei Cloud", (".cdnhwc1.com", ".cdnhwc2.com", ".cdnhwc3.com")),
    ("Baishan Cloud", (".bsgslb.cn", ".bsgslb.com", ".trpcdn.net")),
    ("Knownsec", (".365cyd.cn", ".365cyd.com", ".365cyd.net")),  # 知道创宇的创宇盾
]
# 名字中间带这些片段的（后面跟着的几个字母或数字会变）
_CDN_BY_NAME_PART = [
    ("Tencent Cloud", ".eo.dnse"),  # 腾讯云 EdgeOne：www.qq.com.eo.dnse2.com
    ("Alibaba Cloud", ".kunlun"),  # 阿里云 CDN：www.163.com.w.kunluncan.com
    ("Alibaba Cloud", ".queniu"),  # 阿里云全站加速：www.zju.edu.cn.queniusa.com
]


def detect_cdn(headers: dict[str, str], cname: str = "") -> str:
    """认 CDN 或托管平台，认不出来返回空字符串。认不出来不等于没有。

    先看 DNS 最终指向谁：那才是和访问者握手的一方。响应头可能是后面一层留下的
    （实测 www.goldmansachs.com 前面是 Akamai，响应头却带着源站 CloudFront 的痕迹），
    所以只在 DNS 看不出来时才用。
    """
    name = "." + cname.lower().rstrip(".")
    for label, suffixes in _CDN_BY_NAME:
        if name.endswith(suffixes):
            return label
    for label, part in _CDN_BY_NAME_PART:
        if part in name:
            return label
    h = headers
    server = h.get("server", "").lower()
    via = h.get("via", "").lower()
    if "cf-ray" in h or server == "cloudflare":
        return "Cloudflare"
    if "x-amz-cf-id" in h or "cloudfront" in via or "cloudfront" in h.get("x-cache", "").lower():
        return "CloudFront"
    if server.startswith("akamai") or "akamai-grn" in h or "ak_p" in h.get("server-timing", "") or any(k.startswith("x-akamai") for k in h):
        return "Akamai"
    if "x-fastly-request-id" in h or h.get("x-served-by", "").startswith("cache-"):
        return "Fastly"
    if "x-azure-ref" in h or "x-msedge-ref" in h:
        return "Azure"
    if server in ("gws", "esf", "gse", "sffe", "google frontend") or "google" in via:
        return "Google"
    if "x-iinfo" in h or "incapsula" in h.get("x-cdn", "").lower() or "imperva" in h.get("x-cdn", "").lower():
        return "Imperva"
    if "eagleid" in h or "ali-swift-global-savetime" in h:
        return "Alibaba Cloud"
    if "x-nws-log-uuid" in h:
        return "Tencent Cloud"
    if "x-ws-request-id" in h:
        return "Wangsu"
    if server.startswith("awselb"):
        return "AWS"
    if server == "netlify" or "x-nf-request-id" in h:
        return "Netlify"
    if server == "vercel" or "x-vercel-id" in h:
        return "Vercel"
    if "wordpress vip" in h.get("x-powered-by", "").lower():
        return "WordPress VIP"
    return ""
