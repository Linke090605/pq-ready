"""证书检测：取回网站证书，解析公钥算法、密钥长度和有效期。

这部分不依赖 OpenSSL 3.5，用 Python 自带的 ssl 就能取回证书。
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa


@dataclass
class CertInfo:
    key_type: str  # "RSA" / "EC" / "Ed25519" / 其他
    key_bits: int  # RSA 是模长（2048、3072…），EC 是曲线位数（256、384…）
    curve: str | None  # EC 曲线名，如 "secp256r1"；RSA 为 None
    not_before: datetime
    not_after: datetime
    issuer: str  # 签发者，用来识别 CDN（比如 Cloudflare、Google Trust Services）

    @property
    def lifetime_days(self) -> int:
        """证书总有效期（天）。RFC 5280：notBefore 和 notAfter 两头都算，所以 +1 秒。"""
        return (self.not_after - self.not_before + timedelta(seconds=1)).days


def fetch_cert_pem(host: str, port: int = 443, timeout: float = 10.0) -> str:
    """取回 host 的叶子证书（PEM 文本）。

    ssl.get_server_certificate 内部用 server_hostname=host 握手，会发送 SNI，
    所以 CDN 后面的网站也能拿到对的证书。这里只读证书，不校验信任链。
    """
    return ssl.get_server_certificate((host, port), timeout=timeout)


def parse_cert(pem: str) -> CertInfo:
    """把 PEM 证书解析成 CertInfo。"""
    cert = x509.load_pem_x509_certificate(pem.encode())
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        key_type, bits, curve = "RSA", key.key_size, None
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, bits, curve = "EC", key.curve.key_size, key.curve.name
    elif isinstance(key, ed25519.Ed25519PublicKey):
        key_type, bits, curve = "Ed25519", 256, None
    else:  # 少见的类型只记类名
        key_type, bits, curve = type(key).__name__, getattr(key, "key_size", 0), None

    return CertInfo(
        key_type=key_type,
        key_bits=bits,
        curve=curve,
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        issuer=cert.issuer.rfc4514_string(),
    )
