"""检测服务的安全检查：只检测公网上的网站。

检测服务会按用户输入的域名去连接对方。不加限制的话，有人可以填一个指向内网地址的域名，
让服务器替他去连它自己才够得着的机器（这类攻击叫 SSRF）。这里做三件事：

- clean_host()：用户输入的必须是一个公网域名。规则和网页（pqready/page/app.js）、
  数据库（supabase/schema.sql）里的一致，tests/test_site.py 会核对。
- is_public()：一个 IP 地址是不是公网地址。内网、本机、链路本地、保留地址、云平台内部地址都不是。
- public_only()：交给 web.visit() 和 scan.scan_one() 的 guard 参数。每次连接之前，把域名解析出的
  全部地址交给它核对；只要有一个不是公网地址，或者端口不是 443、80，就抛 Refused，整次检测作废。
  核对过的地址直接拿去连，不再解析第二遍，所以对方没法在“核对”和“连接”之间把域名改指向别处。

批量扫描（python -m pqready scan）测的是清单里写好的网站，不经过这里。
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

# 下面两条规则和 supabase/schema.sql 的 domains_host_format、pqready/page/app.js 的 HOST / NOT_PUBLIC 一致
HOST = r"([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})"
NOT_PUBLIC = r"\.(local|localhost|localdomain|internal|intranet|lan|home|corp|test|example|invalid|onion|arpa)"
_HOST = re.compile(HOST)
_NOT_PUBLIC = re.compile(NOT_PUBLIC + "$")

PORTS = (443, 80)  # 只连这两个端口：443 握手，80 只用来看它会不会把人带到 https
MAX_PER_FAMILY = 3  # 一个域名的 IPv4、IPv6 地址各最多试这么多个（每个连不上的地址都要等到超时）

# IANA 登记的特殊用途 IPv4 地址段里不能从公网到达的，加上组播和几个云平台内部地址
_BLOCKED_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",        # “本网络”
    "10.0.0.0/8",       # 内网
    "100.64.0.0/10",    # 运营商内部（阿里云的元数据服务 100.100.100.200 也在这里）
    "127.0.0.0/8",      # 本机
    "169.254.0.0/16",   # 链路本地（各家云的元数据服务 169.254.169.254 在这里）
    "172.16.0.0/12",    # 内网
    "192.0.0.0/24",     # IETF 协议保留
    "192.0.2.0/24",     # 文档示例
    "192.88.99.0/24",   # 已废弃的 6to4 中继
    "192.168.0.0/16",   # 内网
    "198.18.0.0/15",    # 设备测试
    "198.51.100.0/24",  # 文档示例
    "203.0.113.0/24",   # 文档示例
    "224.0.0.0/4",      # 组播
    "240.0.0.0/4",      # 保留，含广播地址
    "168.63.129.16/32",  # Azure 平台内部服务：地址在公网段里，但只有 Azure 里的机器够得着
)]
_GLOBAL_V6 = ipaddress.ip_network("2000::/3")  # 公网 IPv6 地址都在这一段里
_BLOCKED_V6 = [ipaddress.ip_network(n) for n in (
    "2001::/23",      # IETF 协议保留（Teredo、测试用地址等）
    "2001:db8::/32",  # 文档示例
    "2002::/16",      # 6to4：地址里嵌着一个 IPv4 地址，可能是内网的
    "3fff::/20",      # 文档示例
)]


class Refused(Exception):
    """这个目标不允许检测。reason 是 "host"（不是公网域名）、"address"（指向的不是公网地址）、"port"（端口不是 443 或 80）。

    故意不是 OSError 的子类：web.visit() 会把连接错误当成“这一跳没连上”接着往下试，
    这个异常要一路抛到最外面，让整次检测作废。
    """

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


def is_host(host: str) -> bool:
    """host 是不是一个写法规范的公网域名（小写、不带端口和路径、不是 IP 地址、不是内网用的后缀）。"""
    return isinstance(host, str) and len(host) <= 253 and _HOST.fullmatch(host) is not None and _NOT_PUBLIC.search(host) is None


def clean_host(text: str) -> str | None:
    """把用户输入的东西变成一个主机名：去掉 https://、路径、端口，中文域名转成 xn-- 的写法。不是公网域名就返回 None。

    和网页上的 toHost() 做的是同一件事；网页已经整理过一遍，这里是服务端再把一次关。
    """
    if not isinstance(text, str):
        return None
    text = text.strip().lower()
    if not text or len(text) > 300 or re.search(r"\s", text):
        return None
    if not re.match(r"[a-z][a-z0-9+.-]*://", text):
        text = "https://" + text
    try:
        parts = urlsplit(text)
        host, _ = parts.hostname or "", parts.port  # 端口写得不成样子时，读 .port 会抛 ValueError
    except ValueError:
        return None
    if host.endswith("."):
        host = host[:-1]
    if not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            return None
    return host if is_host(host) else None


def is_public(address: str) -> bool:
    """address（IP 地址的文本写法）是不是公网地址。写得不对的一律不算。"""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])  # fe80::1%eth0 这样带网卡名的，去掉网卡名
    except (ValueError, AttributeError):
        return False
    if ip.version == 4:
        return ip.is_global and not any(ip in net for net in _BLOCKED_V4)
    # IPv6：必须在公网段里。::1、内网的 fc00::/7、链路本地的 fe80::/10、嵌着 IPv4 地址的 ::ffff:0:0/96 和 64:ff9b::/96 都在这一段之外
    return ip in _GLOBAL_V6 and ip.is_global and not any(ip in net for net in _BLOCKED_V6)


def public_only(host: str, port: int, addresses: list[tuple]) -> list[tuple]:
    """核对一次连接：host 解析出的 addresses（[(地址族, 连接用的地址)]）全都是公网地址才放行。

    返回真正拿去连的地址：IPv4、IPv6 各取排在最前面的几个，顺序不变。
    一个域名同时有公网和内网地址时也整个拒绝：正常的网站不会这样，这样配的多半是想碰运气绕过检查。
    """
    if not is_host(host):
        raise Refused("host", host)
    if port not in PORTS:
        raise Refused("port", str(port))
    for _, sockaddr in addresses:
        if not is_public(sockaddr[0]):
            raise Refused("address", host)
    kept, count = [], {}
    for family, sockaddr in addresses:
        count[family] = count.get(family, 0) + 1
        if count[family] <= MAX_PER_FAMILY:
            kept.append((family, sockaddr))
    return kept

