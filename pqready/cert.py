"""证书检测：取回网站证书，解析公钥算法、密钥长度和有效期。

这部分不依赖 OpenSSL 3.5，用 Python 自带的 ssl 就能取回证书。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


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
        """证书总有效期（天）。"""
        return (self.not_after - self.not_before).days


def fetch_cert_pem(host: str, port: int = 443, timeout: float = 10.0) -> str:
    """取回 host 的叶子证书（PEM 文本）。

    TODO（第 2 周）：提示 ssl.get_server_certificate((host, port), timeout=timeout)
    想一想：它会不会发送 SNI（告诉服务器你要访问哪个域名）？
    如果不发，CDN 后面的网站可能返回别的域名的证书。
    """
    raise NotImplementedError


def parse_cert(pem: str) -> CertInfo:
    """把 PEM 证书解析成 CertInfo。

    TODO（第 2 周）：
    1. cryptography.x509.load_pem_x509_certificate(pem.encode())
    2. cert.public_key() 用 isinstance 判断 RSAPublicKey / EllipticCurvePublicKey / Ed25519PublicKey
    3. RSA 用 key_size；EC 用 curve.name 和 curve.key_size
    4. 有效期用 not_valid_before_utc / not_valid_after_utc
    5. 签发者用 cert.issuer.rfc4514_string()
    """
    raise NotImplementedError
