"""握手检测：调用 OpenSSL 3.5+ 的 s_client，判断 TLS 1.3 和混合后量子密钥交换。

第 1 周先在终端手动跑这些命令（tests/local_servers.sh 会打印示例），
确认成功和失败时的输出长什么样，再动手写这里的代码。
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from functools import cache

PQ_GROUP = "X25519MLKEM768"
MIN_OPENSSL = (3, 5)


@dataclass
class HandshakeResult:
    ok: bool  # 握手是否成功
    detail: str = ""  # 成功：协商出的密钥交换组；失败：原因
    # 失败的方式："alert" 服务器回了 TLS alert / "closed" 服务器直接关了连接 /
    # "timeout" 超时 / "other" 其他（连不上、连接被重置等）
    failure: str = ""


@cache  # 只找一次：批量扫描时每次握手都会调用它
def find_openssl() -> str:
    """找到可用的 OpenSSL 3.5+ 命令行，返回可执行文件路径。

    先看环境变量 PQREADY_OPENSSL，没有再找 brew 装的 openssl@3。
    找不到、运行不了、是 LibreSSL 或版本低于 3.5，都 raise RuntimeError。
    """
    path = os.environ.get("PQREADY_OPENSSL")
    if not path:
        brew = shutil.which("brew")
        if brew is None:
            raise RuntimeError("没找到 Homebrew：先装 Homebrew，再 brew install openssl@3")
        prefix = subprocess.run(
            [brew, "--prefix", "openssl@3"], capture_output=True, text=True
        ).stdout.strip()
        path = os.path.join(prefix, "bin", "openssl")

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


def handshake(
    host: str,
    port: int = 443,
    *,
    groups: str | None = None,
    timeout: float = 10.0,
) -> HandshakeResult:
    """强制 TLS 1.3，用 s_client 和 host 握手一次。

    成功：退出码 0 且输出里有 "New, TLSv1.3"，detail 是协商出的密钥交换组。
    失败：ok=False，detail 是原因，failure 说明是哪一种失败（见 HandshakeResult）。
    自签名证书会打出 verify error，但不影响退出码。
    """
    cmd = [find_openssl(), "s_client", "-connect", f"{host}:{port}", "-servername", host, "-tls1_3"]
    if groups:
        cmd += ["-groups", groups]
    try:
        # input=b"" 相当于 </dev/null：握手完就退出
        p = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return HandshakeResult(False, f"超时（{timeout:g} 秒）", "timeout")

    out = (p.stdout + p.stderr).decode(errors="replace")
    if p.returncode == 0 and "New, TLSv1.3" in out:
        m = re.search(r"Negotiated TLS1\.3 group: (\S+)", out)
        return HandshakeResult(True, m[1] if m else "")

    # 失败：从 OpenSSL 的报错里分清是哪一种（"Connecting to ..." 只是进度提示，不算报错）
    err = [
        line
        for line in p.stderr.decode(errors="replace").splitlines()
        if line.strip() and not line.startswith("Connecting to")
    ]
    error_line = next((line for line in err if ":error:" in line), "")
    if "SSL alert number" in error_line:  # 服务器回了 TLS alert：明确拒绝
        return HandshakeResult(False, error_line, "alert")
    if "unexpected eof while reading" in error_line:  # 服务器什么都没回就断开
        return HandshakeResult(False, error_line, "closed")
    if p.returncode == 0:  # 服务器回了 close_notify 就断开：OpenSSL 不报错，退出码也是 0
        return HandshakeResult(False, "服务器没握手就关闭了连接（close_notify）", "closed")
    return HandshakeResult(False, error_line or (err[-1] if err else f"退出码 {p.returncode}"), "other")


def supports_tls13(host: str, port: int = 443) -> HandshakeResult:
    """只要求 TLS 1.3，不限制密钥交换组。"""
    return handshake(host, port)


def supports_pq_kex(host: str, port: int = 443) -> HandshakeResult:
    """只提供 X25519MLKEM768 一个组并强制 TLS 1.3：服务器不支持就会握手失败。"""
    return handshake(host, port, groups=PQ_GROUP)
