"""握手检测：调用 OpenSSL 3.5+ 的 s_client，判断 TLS 1.3 和混合后量子密钥交换。

第 1 周先在终端手动跑这些命令（tests/local_servers.sh 会打印示例），
确认成功和失败时的输出长什么样，再动手写这里的代码。
"""

from __future__ import annotations

import os  # noqa: F401  find_openssl 会用到 os.environ
import shutil  # noqa: F401  可以用 shutil.which 找 brew
import subprocess  # noqa: F401  handshake 会用到
from dataclasses import dataclass

PQ_GROUP = "X25519MLKEM768"
MIN_OPENSSL = (3, 5)


@dataclass
class HandshakeResult:
    ok: bool  # 握手是否成功
    detail: str = ""  # 失败原因或关键输出，方便排查


def find_openssl() -> str:
    """找到可用的 OpenSSL 3.5+ 命令行，返回可执行文件路径。

    TODO（第 0 周）：
    1. 先看环境变量 PQREADY_OPENSSL，有就用它
    2. 否则运行 `brew --prefix openssl@3`，拼出 .../bin/openssl
    3. 运行 `openssl version`，解析出版本号；低于 MIN_OPENSSL 就 raise RuntimeError，
       提示 brew install openssl@3（Mac 自带的是 LibreSSL，不能用）
    """
    raise NotImplementedError


def handshake(
    host: str,
    port: int = 443,
    *,
    groups: str | None = None,
    timeout: float = 10.0,
) -> HandshakeResult:
    """强制 TLS 1.3，用 s_client 和 host 握手一次。

    要拼的命令大致是：
        openssl s_client -connect HOST:PORT -servername HOST -tls1_3 [-groups X25519MLKEM768]

    TODO（第 2 周）：
    1. 用 subprocess.run 执行：input=b""（相当于 </dev/null，握手完就退出），
       capture_output=True，timeout=timeout
    2. 判断成功：退出码为 0，且输出里有 "New, TLSv1.3"；
       失败时退出码为 1，输出里是 "New, (NONE), Cipher is (NONE)"。
       （这两种字样已在 OpenSSL 3.0 上验证；后量子那一项第 1 周用 3.5 在
       本地测试服务器上再确认一次）
       注意：自签名证书会打出 verify error，但不影响退出码，不用管它
    3. 超时（subprocess.TimeoutExpired）和连不上都算失败，把原因写进 detail
    """
    raise NotImplementedError


def supports_tls13(host: str, port: int = 443) -> HandshakeResult:
    """只要求 TLS 1.3，不限制密钥交换组。"""
    return handshake(host, port)


def supports_pq_kex(host: str, port: int = 443) -> HandshakeResult:
    """只提供 X25519MLKEM768 一个组并强制 TLS 1.3：服务器不支持就会握手失败。"""
    return handshake(host, port, groups=PQ_GROUP)
