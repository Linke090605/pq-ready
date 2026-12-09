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

UA = "pq-ready/0.2 (TLS readiness survey; student project)"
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
    error: str = ""  # 没拿到证书时的原因
    unreachable: bool = False  # 443 端口根本连不上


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


def _chain(sock) -> list[bytes]:
    get = getattr(sock, "get_unverified_chain", None)  # Python 3.13 起才有；更早的版本只能拿到第一张
    if get:
        return [bytes(c) for c in get() or []]
    der = sock.getpeercert(binary_form=True)
    return [der] if der else []


def _fetch(scheme: str, host: str, port: int, path: str, timeout: float):
    """发一个 GET，只读响应头。返回 (状态码, 响应头, TLS 版本, 证书链)。

    TCP 连不上抛普通的 OSError；TCP 连上了但 TLS 握手没成，抛 ssl.SSLError。
    """
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        version, chain = "", []
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False  # 只是测量，不校验证书
            ctx.verify_mode = ssl.CERT_NONE
            try:
                sock = ctx.wrap_socket(sock, server_hostname=host)
            except ssl.SSLError:
                raise
            except OSError as e:  # 握手阶段超时或被断开：服务器是连得上的
                raise ssl.SSLError(1, f"TLS 握手没完成：{why(e)}") from e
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
            return resp.status, headers, version, chain
        except (OSError, http.client.HTTPException):
            if scheme != "https":
                raise
            return 0, {}, version, chain  # TLS 连上了但没等到 HTTP 回应：证书照样能用
    finally:
        sock.close()


def _cname(host: str) -> str:
    try:
        info = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)
        return (info[0][3] or "").rstrip(".").lower()
    except OSError:
        return ""


def visit(host: str, port: int = 443, timeout: float = 10.0) -> Visit:
    """访问 https://host/，在 X 和 www.X 之间跟着跳转走，返回最后一个 TLS 握手成功的主机。"""
    result: Visit | None = None
    first_error: Exception | None = None
    elsewhere = ""  # 跳转想去、但没跟过去的另一个主机名
    scheme, h, p, path = "https", host.lower(), port, "/"
    seen = set()
    for _ in range(MAX_HOPS + 1):
        if (scheme, h, p, path) in seen:  # 跳转绕回来了
            break
        seen.add((scheme, h, p, path))
        try:
            status, headers, version, chain = _fetch(scheme, h, p, path, timeout)
        except (OSError, http.client.HTTPException) as e:
            if first_error is None:
                first_error = e
            if scheme == "https" and h == host.lower() and p == 443 and not result:
                scheme, p = "http", 80  # 根域名的 443 不通：看看 80 端口会不会把人带到主站
                continue
            break
        if scheme == "https":
            result = Visit(host=_name(h, p), tls_version=version, chain=chain, headers=headers)
        location = headers.get("location")
        if status not in REDIRECTS or not location:
            break
        default = 443 if scheme == "https" else 80
        here = f"{scheme}://{h if p == default else f'{h}:{p}'}{path}"
        try:
            nxt = urlsplit(urljoin(here, location))
            nxt_port = nxt.port
        except ValueError:  # Location 写得不成样子（比如端口不是数字）
            break
        if nxt.scheme not in ("http", "https") or not nxt.hostname:
            break
        if not _same_site(host, nxt.hostname):
            elsewhere = nxt.hostname.lower()  # 跳去了别的主机：不跟，只记下来
            break
        scheme, h = nxt.scheme, nxt.hostname.lower()
        p = nxt_port or (443 if scheme == "https" else 80)
        path = (nxt.path or "/") + (f"?{nxt.query}" if nxt.query else "")

    if result is None:
        tcp_level = first_error is not None and not isinstance(first_error, ssl.SSLError)
        return Visit(
            host=_name(host.lower(), port),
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
    ("Azure", (".azureedge.net", ".azurefd.net", ".msedge.net", ".t-msedge.net", ".azurewebsites.net", ".trafficmanager.net", ".cloudapp.azure.com")),
    ("Google", (".googlehosted.com", ".ghs.google.com")),
    ("AWS", (".elb.amazonaws.com", ".awsglobalaccelerator.com")),
    ("Imperva", (".incapdns.net", ".impervadns.net")),
    ("Edgio", (".edgecastcdn.net", ".llnwd.net", ".edgio.net")),
    ("WordPress VIP", (".go-vip.net", ".go-vip.co")),
    ("Netlify", (".netlifyglobalcdn.com", ".netlify.app", ".netlify.com")),
    ("Vercel", (".vercel-dns.com", ".vercel.app")),
    ("Alibaba Cloud", (".alikunlun.com", ".kunlunsl.com", ".kunlunaq.com", ".kunluncan.com", ".kunlunca.com", ".alicdn.com", ".tbcache.com")),
    ("Tencent Cloud", (".dnsv1.com", ".dnsv1.com.cn", ".tcdn.qq.com", ".cdntip.com", ".qcloudcdn.com")),
    ("Wangsu", (".wscdns.com", ".wsglb0.com", ".wsdvs.com", ".cdn20.com", ".lxdns.com")),
    ("Baidu", (".bdydns.com", ".jomodns.com", ".shifen.com", ".wshifen.com", ".yunjiasu-cdn.net")),
    ("Huawei Cloud", (".cdnhwc1.com", ".cdnhwc2.com", ".cdnhwc3.com")),
]
# 名字中间带这些片段的（末尾的数字会变）
_CDN_BY_NAME_PART = [
    ("Tencent Cloud", ".eo.dnse"),  # 腾讯云 EdgeOne：www.qq.com.eo.dnse2.com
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
    if server == "netlify" or "x-nf-request-id" in h:
        return "Netlify"
    if server == "vercel" or "x-vercel-id" in h:
        return "Vercel"
    if "wordpress vip" in h.get("x-powered-by", "").lower():
        return "WordPress VIP"
    return ""
