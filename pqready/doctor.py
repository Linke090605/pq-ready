"""自检：看看环境对不对，并把一个网站的三次握手原始输出存成文件，方便排查。"""

from __future__ import annotations

import platform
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
    else:
        say(f"最后落在：{v.host}")
        say(f"协议：{v.tls_version or '?'}，证书链：{len(v.chain)} 张，CDN：{web.detect_cdn(v.headers, v.cname) or '没认出来'}")
        say(f"HTTP 状态码：{v.status or '没等到 HTTP 回应'}")
        if v.small_hello:
            say("默认的 ClientHello（带后量子密钥）得不到回应，换成只带传统组的才握上手")
        say(f"DNS 最终指向：{v.cname or '?'}")
        if v.redirect:
            say(f"首页还会把人带去：{v.redirect}（不是同一个主机，没跟过去）")
        if v.error:
            say(f"证书没拿到：{v.error}")
        for key in SHOW_HEADERS:
            if key in v.headers:
                say(f"响应头 {key}: {v.headers[key][:120]}")

    # 3. 三次握手，原始输出留着写文件
    name, _, number = v.host.partition(":")
    port = int(number or 443)
    raws = []
    say()
    say(f"== 和 {v.host} 握手 ==")
    for title, groups in (
        ("默认握手", None),
        ("只给后量子组", ":".join(probe.pq_groups())),
        ("只给传统组", probe.CLASSIC_GROUPS),
    ):
        result, raw = probe.handshake_raw(name, port, groups=groups)
        say(f"{title}：{result.how}，密钥交换组 {result.group or '-'}，握手签名 {result.sig or '-'}")
        if not result.ok:
            say(f"  原因：{result.detail}")
        raws.append(f"===== {title} =====\n{raw}")

    with open(output, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n\n" + "\n".join(raws))
    print(f"\n以上内容和 OpenSSL 的原始输出存在 {output}")
