"""评分规则（满分 100）。规则改了，记得同步改 tests/test_score.py 和 README。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class SiteResult:
    tls13: bool
    pq_kex: bool
    cert_lifetime_days: int | None  # 取不到证书时为 None
    key_type: str | None  # "RSA" / "EC" / "Ed25519" / ...
    key_bits: int | None


def score(r: SiteResult) -> int:
    """按规则打分：

    - 后量子密钥交换：支持得 50 分
    - TLS 1.3：支持得 20 分
    - 证书有效期：≤ 47 天 20 分，≤ 100 天 15 分，≤ 200 天 8 分，更长或未知 0 分
    - 证书密钥：EC 或 Ed25519 且 ≥ 256 位、RSA ≥ 3072 得 10 分；RSA 2048 得 5 分；其他 0 分
    """
    total = 0
    if r.pq_kex:
        total += 50
    if r.tls13:
        total += 20

    days = r.cert_lifetime_days
    if days is not None:
        if days <= 47:
            total += 20
        elif days <= 100:
            total += 15
        elif days <= 200:
            total += 8

    bits = r.key_bits or 0
    if r.key_type in ("EC", "Ed25519") and bits >= 256:
        total += 10
    elif r.key_type == "RSA" and bits >= 3072:
        total += 10
    elif r.key_type == "RSA" and bits >= 2048:
        total += 5
    return total


def grade(total: int) -> str:
    """A ≥ 85，B 65–84，C 40–64，D < 40。"""
    if total >= 85:
        return "A"
    if total >= 65:
        return "B"
    if total >= 40:
        return "C"
    return "D"
