"""握手检测：调用 OpenSSL 3.5+ 的 s_client，判断 TLS 1.3 和混合后量子密钥交换。"""

from __future__ import annotations

import errno
import os
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from functools import cache

PQ_GROUP = "X25519MLKEM768"  # 最常见的混合组，OpenSSL 必须认识它
PQ_CANDIDATES = (PQ_GROUP, "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
CLASSIC_GROUPS = "X25519:P-256:P-384"  # 只给传统组：用来排除“带后量子 key share 的 ClientHello 握不了手”
MIN_OPENSSL = (3, 5)
_CURVES = {"prime256v1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
_ALERTS = {40: "握手失败", 47: "参数不合法", 70: "协议版本不支持", 80: "内部错误", 86: "不接受降级", 109: "缺少扩展", 112: "不认识这个域名"}


@dataclass
class HandshakeResult:
    ok: bool  # 握手是否成功
    detail: str = ""  # 失败时的原因
    # 失败的方式："alert" 服务器回了 TLS alert / "closed" 服务器直接关了连接 /
    # "reset" 连接被对方重置 / "timeout" 超时 / "other" 其他（比如连不上）
    failure: str = ""
    group: str = ""  # 成功时协商出的密钥交换组
    sig: str = ""  # 成功时服务器握手签名用的算法，如 ecdsa_secp256r1_sha256
    alert: int | None = None  # failure 是 "alert" 时的编号：40 握手失败，70 协议版本不支持

    @property
    def how(self) -> str:
        """一句话结果，写进 CSV：ok / alert 40 / closed / reset / timeout / other。"""
        if self.ok:
            return "ok"
        return f"alert {self.alert}" if self.alert is not None else self.failure


def negotiated_group(output: str) -> str:
    """从 s_client 的输出里读出协商出的密钥交换组，读不到返回空字符串。

    后量子混合组打印的是    Negotiated TLS1.3 group: X25519MLKEM768
    传统组没有这一行，而是  Peer Temp Key: X25519, 253 bits
                      或  Peer Temp Key: ECDH, prime256v1, 256 bits
    """
    m = re.search(r"Negotiated TLS1\.3 group: (\S+)", output)
    if m:
        return m[1]
    m = re.search(r"(?:Peer|Server) Temp Key: (.+)", output)  # OpenSSL 3.2 之前叫 Server Temp Key
    if not m:
        return ""
    parts = [part.strip() for part in m[1].split(",")]
    if parts[0] == "ECDH" and len(parts) > 1:
        return _CURVES.get(parts[1], parts[1])
    if parts[0] == "DH" and len(parts) > 1:  # "DH, 2048 bits"
        return "ffdhe" + parts[1].split()[0]
    return parts[0]


@cache  # 只找一次：批量扫描时每次握手都会调用它
def find_openssl() -> str:
    """找到可用的 OpenSSL 3.5+ 命令行，返回可执行文件路径。

    先看环境变量 PQREADY_OPENSSL；没有就找 brew 装的 openssl@3；没有 Homebrew（比如 Linux）就用 PATH 里的 openssl。
    找不到、运行不了、是 LibreSSL 或版本低于 3.5，都 raise RuntimeError。
    """
    path = os.environ.get("PQREADY_OPENSSL")
    if not path:
        brew = shutil.which("brew")
        if brew:
            prefix = subprocess.run(
                [brew, "--prefix", "openssl@3"], capture_output=True, text=True
            ).stdout.strip()
            path = os.path.join(prefix, "bin", "openssl")
        else:
            path = shutil.which("openssl")
            if path is None:
                raise RuntimeError("没找到 openssl：macOS 上先装 Homebrew 再 brew install openssl@3，Linux 上装系统自带的 OpenSSL 3.5 以上")

    try:
        out = subprocess.run([path, "version"], capture_output=True, text=True).stdout
    except OSError as e:  # 文件不存在或不能执行
        raise RuntimeError(f"运行不了 {path}：先 brew install openssl@3") from e

    # 正常是 "OpenSSL 3.5.10 30 Sep 2025 ..."；Mac 自带的是 "LibreSSL 3.3.6"，匹配不上
    m = re.match(r"OpenSSL (\d+)\.(\d+)", out)
    if not m or (int(m[1]), int(m[2])) < MIN_OPENSSL:
        found = out.strip() or "没有输出"
        raise RuntimeError(f"需要 OpenSSL 3.5 以上，{path} 是 {found}：运行 brew install openssl@3")
    return path


def command(host: str, port: int = 443, groups: str | None = None, version: str | None = "1.3", address: str | None = None) -> list[str]:
    """拼出一次握手要运行的命令。version 是 "1.3"、"1.2"，或者 None（不限版本，让双方自己商量）。

    address 是要连的 IP 地址：一个域名常有好几个地址，给了就只连这一个，握手时报的域名（SNI）不变。
    """
    target = host
    if address:
        target = f"[{address}]" if ":" in address else address  # IPv6 地址要加方括号
    cmd = [find_openssl(), "s_client", "-connect", f"{target}:{port}", "-servername", host]
    if version:
        cmd.append("-tls" + version.replace(".", "_"))
    if groups:
        cmd += ["-groups", groups]
    return cmd


@cache
def pq_groups() -> tuple[str, ...]:
    """这个 OpenSSL 认识哪些后量子混合组。不认识 X25519MLKEM768 就 raise RuntimeError。"""
    with socket.socket() as s:  # 找一个肯定没人监听的端口
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    known = []
    for group in PQ_CANDIDATES:
        p = subprocess.run(command("127.0.0.1", port, group), input=b"", capture_output=True, timeout=10)
        # 组名认识：会去连那个端口，然后报连接失败。不认识：还没连就报错退出。
        if b"connect" in (p.stdout + p.stderr).lower():
            known.append(group)
    if PQ_GROUP not in known:
        raise RuntimeError(f"这个 OpenSSL（{find_openssl()}）不认识 {PQ_GROUP}，测不了后量子密钥交换")
    return tuple(known)


def handshake_raw(
    host: str,
    port: int = 443,
    *,
    groups: str | None = None,
    timeout: float = 10.0,
    version: str | None = "1.3",
    address: str | None = None,
) -> tuple[HandshakeResult, str]:
    """握手一次，返回 (结果, OpenSSL 的原始输出)。原始输出给自检和排查用。

    扫描只用默认的 version="1.3"。自检排查时会换成 "1.2" 或 None（不限版本），看服务器到底肯用什么握手。
    address 见 command()。
    """
    cmd = command(host, port, groups, version, address)
    try:
        # input=b"" 相当于 </dev/null：握手完就退出
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return HandshakeResult(False, f"超时（{timeout:g} 秒）", "timeout"), f"$ {' '.join(cmd)}\n超时（{timeout:g} 秒）\n"

    stdout, stderr = p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")
    raw = f"$ {' '.join(cmd)}\n退出码 {p.returncode}\n--- 标准输出 ---\n{stdout}\n--- 错误输出 ---\n{stderr}\n"
    if version == "1.3":
        done = "New, TLSv1.3" in stdout + stderr
    else:  # 握手没成时这一行是 "New, (NONE), Cipher is (NONE)"
        done = re.search(r"^New, \S+, Cipher is (?!\(NONE\))\S", stdout, re.M) is not None
    if p.returncode == 0 and done:
        sig = re.search(r"Peer signature type: (\S+)", stdout)
        return HandshakeResult(True, group=negotiated_group(stdout), sig=sig[1] if sig else ""), raw

    # 失败：从 OpenSSL 的报错里分清是哪一种（"Connecting to ..." 只是进度提示，不算报错）
    err = [line for line in stderr.splitlines() if line.strip() and not line.startswith("Connecting to")]
    error_line = next((line for line in err if ":error:" in line), "")
    alert = re.search(r"SSL alert number (\d+)", error_line)
    if alert:  # 服务器回了 TLS alert：明确拒绝
        number = int(alert[1])
        name = _ALERTS.get(number)
        return HandshakeResult(False, f"服务器回了 TLS alert {number}" + (f"（{name}）" if name else ""), "alert", alert=number), raw
    if "unexpected eof while reading" in error_line:  # 服务器什么都没回就断开
        return HandshakeResult(False, "服务器没回应就断开了连接", "closed"), raw
    if p.returncode == 0:  # 服务器回了 close_notify 就断开：OpenSSL 不报错，退出码也是 0
        return HandshakeResult(False, "服务器没握手就关闭了连接（close_notify）", "closed"), raw
    # 对方直接重置了连接。OpenSSL 打印的是 write:errno=54 这样的行（macOS 是 54，Linux 是 104）
    if "Connection reset" in stderr or re.search(rf"\b(?:read|write):errno={errno.ECONNRESET}\b", stderr):
        return HandshakeResult(False, "连接被对方重置", "reset"), raw
    return HandshakeResult(False, error_line or (err[-1] if err else f"退出码 {p.returncode}"), "other"), raw


def handshake(
    host: str,
    port: int = 443,
    *,
    groups: str | None = None,
    timeout: float = 10.0,
    address: str | None = None,
) -> HandshakeResult:
    """强制 TLS 1.3，用 s_client 和 host 握手一次。给了 address 就只连那个 IP 地址。

    成功：退出码 0 且输出里有 "New, TLSv1.3"，结果里带上协商出的组和握手签名算法。
    失败：ok=False，detail 是原因，failure 说明是哪一种失败（见 HandshakeResult）。
    自签名证书会打出 verify error，但不影响退出码。
    """
    return handshake_raw(host, port, groups=groups, timeout=timeout, address=address)[0]


def supports_tls13(host: str, port: int = 443, address: str | None = None) -> HandshakeResult:
    """用 OpenSSL 默认的 ClientHello 握手（和新版浏览器一样，带后量子和传统两种 key share）。"""
    return handshake(host, port, address=address)


def supports_tls13_classic(host: str, port: int = 443, address: str | None = None) -> HandshakeResult:
    """只提供传统的密钥交换组。默认握手没测成时用它再确认一次 TLS 1.3。"""
    return handshake(host, port, groups=CLASSIC_GROUPS, address=address)


def supports_pq_kex(host: str, port: int = 443, address: str | None = None) -> HandshakeResult:
    """只提供后量子混合组并强制 TLS 1.3：服务器一个都不支持就会握手失败。"""
    return handshake(host, port, groups=":".join(pq_groups()), address=address)
