"""自检：看看环境对不对，并把一个网站的几次握手原始输出存成文件，方便排查。"""

from __future__ import annotations

import http.client
import platform
import re
import ssl
import subprocess

from . import probe, web

SHOW_HEADERS = ("server", "via", "cf-ray", "x-cache", "x-served-by", "x-amz-cf-id", "server-timing", "location")
MAX_ADDRESSES = 6  # 逐个地址握手时最多试几个


def _protocol(raw: str) -> str:
    """从 s_client 的输出里读出协商到的协议版本。"""
    found = re.search(r"^\s*Protocol\s*: (\S+)", raw, re.M)
    if found:
        return found[1]
    # 老一点的 OpenSSL 不打印 Protocol 那一行；TLS 1.3 的加密套件只有 TLS 1.3 能用
    return "TLSv1.3" if "New, TLSv1.3" in raw else "?"


def run(target: str = "www.cloudflare.com", output: str = "doctor.txt") -> None:
    lines: list[str] = []

    def say(text: str = "") -> None:
        print(text)
        lines.append(text)

    # 1. 环境
    openssl = probe.find_openssl()
    version = subprocess.run([openssl, "version"], capture_output=True, text=True).stdout.strip()
    say(f"OpenSSL：{version}（{openssl}）")
    say(f"认识的后量子混合组：{'、'.join(probe.pq_groups())}")
    say(f"Python：{platform.python_version()}，它自带的 TLS 库：{ssl.OPENSSL_VERSION}")
    whole = hasattr(ssl.SSLSocket, "get_unverified_chain")
    say(f"证书链：{'能读整条' if whole else '只能读到网站自己的那张（读整条需要 Python 3.13 以上）'}")

    # 2. 访问一次
    host, _, number = target.partition(":")
    say()
    say(f"== 访问 {target} ==")
    v = web.visit(host, int(number or 443))
    if v.unreachable:
        say(f"连不上：{v.error}")
    elif v.error:
        say(f"连得上，但 TLS 握手没成，证书没拿到：{v.error}")
    else:
        say(f"最后落在：{v.host}，连的地址：{v.address or '?'}")
        if v.skipped:
            say(f"排在它前面、握手没回应而被跳过的地址：{'、'.join(v.skipped)}")
        say(f"协议：{v.tls_version or '?'}，证书链：{len(v.chain)} 张，CDN：{web.detect_cdn(v.headers, v.cname) or '没认出来'}")
        say(f"HTTP 状态码：{v.status or '没等到 HTTP 回应'}")
        if v.small_hello:
            say("默认的 ClientHello（带后量子密钥）得不到回应，换成只带传统组的才握上手")
        say(f"DNS 最终指向：{v.cname or '?'}")
        if v.redirect:
            say(f"首页还会把人带去：{v.redirect}（不是同一个主机，没跟过去）")
        for key in SHOW_HEADERS:
            if key in v.headers:
                say(f"响应头 {key}: {v.headers[key][:120]}")

    name, _, number = v.host.partition(":")
    port = int(number or 443)
    raws = []
    trouble = bool(v.error) and not v.unreachable  # 连得上，但握手没成：多试几种，看卡在哪
    odd = trouble or v.small_hello or bool(v.skipped)  # 访问首页时不顺利
    pin = v.address  # OpenSSL 的握手连哪个地址：和访问首页时用的同一个
    addresses: list[tuple] = []
    if not v.unreachable:
        try:
            addresses = web._addresses(name, port)
        except OSError as e:
            say(f"查不到地址：{web.why(e)}")
    good = None  # 第一个握得上手的地址
    if len(addresses) > 1 or (odd and addresses):
        # 一个域名常有好几个地址（几台服务器），表现可能不一样：每个地址各握一次手
        say()
        more = f"，只试前 {MAX_ADDRESSES} 个" if len(addresses) > MAX_ADDRESSES else ""
        say(f"== 这个域名有 {len(addresses)} 个地址，每个各握一次手{more} ==")
        for family, sockaddr in addresses[:MAX_ADDRESSES]:
            try:
                page = web._fetch_at("https", name, port, "/", 10.0, family, sockaddr)
                first = f"握上了（{page.version}）"
                good = good or (family, sockaddr)
            except (OSError, http.client.HTTPException) as e:
                first = web.why(e)
            result, raw = probe.handshake_raw(name, port, version=None, address=sockaddr[0])
            if result.ok:
                second = f"握上了（{_protocol(raw)}）"
            else:
                second = result.detail
                raws.append(f"===== 地址 {sockaddr[0]}，不限 TLS 版本 =====\n{raw}")
            say(f"{sockaddr[0]}：访问首页用的 TLS 库 {first}；OpenSSL 命令行 {second}")
    if odd and addresses:
        family, sockaddr = good or addresses[0]
        pin = pin or (sockaddr[0] if good else "")
        say()
        say(f"== 对 {sockaddr[0]} 换几种 ClientHello 各试一次（访问首页用的 TLS 库） ==")
        for title, options in (
            ("默认（TLS 1.2 和 1.3 都行，带后量子密钥）", {}),
            ("只带传统组（小 ClientHello）", {"small_hello": True}),
            ("最高只到 TLS 1.2", {"max_tls12": True}),
        ):
            try:
                page = web._fetch_at("https", name, port, "/", 10.0, family, sockaddr, **options)
                say(f"{title}：握上了，{page.version}，证书链 {len(page.chain)} 张，HTTP 状态码 {page.status or '没等到'}")
            except (OSError, http.client.HTTPException) as e:
                say(f"{title}：{web.why(e)}")

    # 3. 用 OpenSSL 命令行握手，原始输出留着写文件
    say()
    say(f"== 和 {v.host} 握手（OpenSSL 命令行{f'，连 {pin}' if pin else ''}） ==")
    tries = [
        ("默认握手", None, "1.3"),
        ("只给后量子组", ":".join(probe.pq_groups()), "1.3"),
        ("只给传统组", probe.CLASSIC_GROUPS, "1.3"),
        ("不限 TLS 版本", None, None),
    ]
    if trouble:
        tries.append(("只用 TLS 1.2", None, "1.2"))
    for title, groups, version in tries:
        result, raw = probe.handshake_raw(name, port, groups=groups, version=version, address=pin or None)
        if version == "1.3":
            say(f"{title}：{result.how}，密钥交换组 {result.group or '-'}，握手签名 {result.sig or '-'}")
        else:
            cipher = re.search(r"^New, \S+, Cipher is (\S+)", raw, re.M)
            used = f"，协议 {_protocol(raw)}，加密套件 {cipher[1] if cipher else '?'}" if result.ok else ""
            say(f"{title}：{result.how}{used}")
        if not result.ok:
            say(f"  原因：{result.detail}")
        raws.append(f"===== {title} =====\n{raw}")

    with open(output, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n\n" + "\n".join(raws))
    print(f"\n以上内容和 OpenSSL 的原始输出存在 {output}")
