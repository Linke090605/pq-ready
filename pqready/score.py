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

    TODO（第 3 周）：实现它，让 tests/test_score.py 全部通过。
    """
    raise NotImplementedError


def grade(total: int) -> str:
    """A ≥ 85，B 65–84，C 40–64，D < 40。

    TODO（第 3 周）
    """
    raise NotImplementedError
