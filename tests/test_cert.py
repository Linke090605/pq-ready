"""第 2 周验收：cert.py。

前几条不联网：用 cryptography 现场造证书来测 parse_cert。
最后一条连本地测试服务器 8443（要先跑 bash tests/local_servers.sh）。
"""

import socket
from datetime import datetime, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from pqready.cert import chain_keys, fetch_cert_pem, parse_cert, parse_der

# 第 1 周记下的 google.com 证书时间
NOT_BEFORE = datetime(2026, 11, 3, 8, 26, 50, tzinfo=timezone.utc)
NOT_AFTER = datetime(2027, 1, 26, 8, 26, 49, tzinfo=timezone.utc)


def make_pem(key):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PQ-Ready Test CA")])
    algo = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .sign(key, algo)
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


@pytest.mark.parametrize(
    "key, key_type, bits, curve",
    [
        (rsa.generate_private_key(65537, 2048), "RSA", 2048, None),
        (ec.generate_private_key(ec.SECP256R1()), "EC", 256, "secp256r1"),
        (ec.generate_private_key(ec.SECP384R1()), "EC", 384, "secp384r1"),
        (ed25519.Ed25519PrivateKey.generate(), "Ed25519", 256, None),
    ],
    ids=["rsa2048", "p256", "p384", "ed25519"],
)
def test_key_info(key, key_type, bits, curve):
    info = parse_cert(make_pem(key))
    assert (info.key_type, info.key_bits, info.curve) == (key_type, bits, curve)


def test_issuer_and_dates():
    info = parse_cert(make_pem(ec.generate_private_key(ec.SECP256R1())))
    assert "PQ-Ready Test CA" in info.issuer
    assert info.not_before == NOT_BEFORE
    assert info.not_after == NOT_AFTER


def test_lifetime_counts_both_ends():
    # RFC 5280：notBefore 和 notAfter 这两秒都算有效期，所以差值要 +1 秒，这张正好 84 天
    info = parse_cert(make_pem(ec.generate_private_key(ec.SECP256R1())))
    assert info.lifetime_days == 84


def to_der(pem):
    return x509.load_pem_x509_certificate(pem.encode()).public_bytes(serialization.Encoding.DER)


def test_der_and_signature_algorithm():
    # 握手时服务器发来的是 DER 格式；sig_alg 是签发者给这张证书签名用的算法
    info = parse_der(to_der(make_pem(ec.generate_private_key(ec.SECP256R1()))))
    assert (info.key_type, info.key_bits, info.sig_alg) == ("EC", 256, "ecdsa-with-SHA256")
    info = parse_der(to_der(make_pem(rsa.generate_private_key(65537, 2048))))
    assert (info.key_type, info.key_bits, info.sig_alg) == ("RSA", 2048, "sha256WithRSAEncryption")


def test_chain_keys():
    ders = [to_der(make_pem(key)) for key in (
        ec.generate_private_key(ec.SECP256R1()),
        ec.generate_private_key(ec.SECP384R1()),
        rsa.generate_private_key(65537, 2048),
    )]
    assert chain_keys(ders) == "EC 256 / EC 384 / RSA 2048"
    assert chain_keys([ders[0], b"not a certificate"]) == "EC 256 / ?"  # 解析不了的那张记成 ?
    assert chain_keys([]) == ""


def _port_open(port):
    try:
        with socket.create_connection(("localhost", port), timeout=1):
            return True
    except OSError:
        return False


@pytest.mark.skipif(not _port_open(8443), reason="本地测试服务器没开：另开终端跑 bash tests/local_servers.sh")
def test_fetch_from_local_server():
    # local_servers.sh 生成的是 P-256、30 天的自签名证书
    info = parse_cert(fetch_cert_pem("localhost", 8443))
    assert (info.key_type, info.key_bits, info.curve) == ("EC", 256, "secp256r1")
    assert info.lifetime_days == 30
