"""评分规则的单元测试：期望已经按立项书写好，第 3 周去实现 score() 和 grade() 让它们通过。"""

import pytest

from pqready.score import SiteResult, grade, score


def make(**kw):
    base = dict(tls13=False, pq_kex=False, cert_lifetime_days=None, key_type=None, key_bits=None)
    base.update(kw)
    return SiteResult(**base)


def test_best_case_is_100():
    r = make(tls13=True, pq_kex=True, cert_lifetime_days=47, key_type="EC", key_bits=256)
    assert score(r) == 100


def test_tls13_without_pq():
    # TLS 1.3（20）+ 90 天证书（15）+ RSA-2048（5）
    r = make(tls13=True, cert_lifetime_days=90, key_type="RSA", key_bits=2048)
    assert score(r) == 40


def test_missing_cert_only_counts_handshake():
    assert score(make(tls13=True, pq_kex=True)) == 70


@pytest.mark.parametrize(
    "days, points",
    [(47, 20), (48, 15), (100, 15), (101, 8), (200, 8), (201, 0), (398, 0)],
)
def test_cert_lifetime_thresholds(days, points):
    assert score(make(cert_lifetime_days=days)) == points


@pytest.mark.parametrize(
    "key_type, bits, points",
    [
        ("EC", 256, 10),
        ("EC", 384, 10),
        ("Ed25519", 256, 10),
        ("RSA", 4096, 10),
        ("RSA", 3072, 10),
        ("RSA", 2048, 5),
        ("RSA", 1024, 0),
    ],
)
def test_key_strength(key_type, bits, points):
    assert score(make(key_type=key_type, key_bits=bits)) == points


@pytest.mark.parametrize(
    "total, expected",
    [(100, "A"), (85, "A"), (84, "B"), (65, "B"), (64, "C"), (40, "C"), (39, "D"), (0, "D")],
)
def test_grade_boundaries(total, expected):
    assert grade(total) == expected
