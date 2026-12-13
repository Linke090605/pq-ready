"""自检：看看环境对不对，并把一个网站的几次握手原始输出存成文件，方便排查。"""

from __future__ import annotations

import http.client
import platform
import re
import socket
import ssl
import subprocess

from . import probe, web

SHOW_HEADERS = ("server", "via", "cf-ray", "x-cache", "x-served-by", "x-amz-cf-id", "server-timing", "location")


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
        say(f"最后落在：{v.host}")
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
    trouble = bool(v.error) and not v.unreachable  # 连得上，但握手没成：多试几种，看卡在哪
    if trouble or v.small_hello:
        say()
        say("== 访问首页用的 TLS 库（Python 自带的），换几种 ClientHello 各试一次 ==")
        try:
            found = socket.getaddrinfo(name, port, type=socket.SOCK_STREAM)
            say(f"DNS 解析到：{'、'.join(dict.fromkeys(item[4][0] for item in found))}")
        except OSError as e:
            say(f"DNS 解析到：{web.why(e)}")
        for title, options in (
            ("默认（TLS 1.2 和 1.3 都行，带后量子密钥）", {}),
            ("只带传统组（小 ClientHello）", {"small_hello": True}),
            ("最高只到 TLS 1.2", {"max_tls12": True}),
        ):
            try:
                status, _, version, chain = web._fetch("https", name, port, "/", 10.0, **options)
                say(f"{title}：握上了，{version}，证书链 {len(chain)} 张，HTTP 状态码 {status or '没等到'}")
            except (OSError, http.client.HTTPException) as e:
                say(f"{title}：{web.why(e)}")

    # 3. 用 OpenSSL 命令行握手，原始输出留着写文件
    raws = []
    say()
    say(f"== 和 {v.host} 握手（OpenSSL 命令行） ==")
    tries = [
        ("默认握手", None, "1.3"),
        ("只给后量子组", ":".join(probe.pq_groups()), "1.3"),
        ("只给传统组", probe.CLASSIC_GROUPS, "1.3"),
        ("不限 TLS 版本", None, None),
    ]
    if trouble:
        tries.append(("只用 TLS 1.2", None, "1.2"))
    for title, groups, version in tries:
        result, raw = probe.handshake_raw(name, port, groups=groups, version=version)
        if version == "1.3":
            say(f"{title}：{result.how}，密钥交换组 {result.group or '-'}，握手签名 {result.sig or '-'}")
        else:
            protocol = re.search(r"^\s*Protocol\s*: (\S+)", raw, re.M)
            cipher = re.search(r"^New, \S+, Cipher is (\S+)", raw, re.M)
            # 老一点的 OpenSSL 不打印 Protocol 那一行；TLS 1.3 的加密套件只有 TLS 1.3 能用
            name13 = "TLSv1.3" if "New, TLSv1.3" in raw else "?"
            used = f"，协议 {protocol[1] if protocol else name13}，加密套件 {cipher[1] if cipher else '?'}" if result.ok else ""
            say(f"{title}：{result.how}{used}")
        if not result.ok:
            say(f"  原因：{result.detail}")
        raws.append(f"===== {title} =====\n{raw}")

    with open(output, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n\n" + "\n".join(raws))
    print(f"\n以上内容和 OpenSSL 的原始输出存在 {output}")
