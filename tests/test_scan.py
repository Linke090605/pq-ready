"""第 3 周验收：scan.py。

前面的测试不联网：用假的握手结果和假的证书，只测 scan.py 自己的逻辑。
最后几条连本地测试服务器（要先另开终端跑 bash tests/local_servers.sh），没开会被跳过。
"""

import csv
import re
import socket
import ssl
from datetime import datetime, timedelta, timezone

import pytest

from pqready import cert, probe, scan
from pqready.__main__ import main
from pqready.cert import CertInfo
from pqready.probe import HandshakeResult

OK = HandshakeResult(True, "X25519MLKEM768")
# 握手失败的三种方式（见 probe.HandshakeResult.failure）
REFUSED = HandshakeResult(False, "40E7:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:rec_layer_s3.c:916:SSL alert number 40", "alert")
NO_TLS13 = HandshakeResult(False, "40E7:error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:rec_layer_s3.c:916:SSL alert number 70", "alert")
CLOSED = HandshakeResult(False, "服务器没握手就关闭了连接（close_notify）", "closed")
TIMEOUT = HandshakeResult(False, "超时（10 秒）", "timeout")


def make_info(days=84, key_type="EC", bits=256, curve="secp256r1"):
    """一张 10 天前签发、总有效期 days 天的证书。"""
    start = datetime.now(timezone.utc) - timedelta(days=10)
    return CertInfo(key_type, bits, curve, start, start + timedelta(days=days, seconds=-1), "CN=Test CA")


def install(monkeypatch, tls13, pq, info):
    """换上假的检测函数。info 是 CertInfo，或者取证书时要抛出的异常。返回调用记录。"""
    calls = []

    def fetch(host, port=443, timeout=10.0):
        calls.append("cert")
        if isinstance(info, Exception):
            raise info
        return "PEM"

    def tls13_check(host, port=443):
        calls.append("tls13")
        return tls13

    def pq_check(host, port=443):
        calls.append("pq")
        return pq

    monkeypatch.setattr(cert, "fetch_cert_pem", fetch)
    monkeypatch.setattr(cert, "parse_cert", lambda pem: info)
    monkeypatch.setattr(probe, "supports_tls13", tls13_check)
    monkeypatch.setattr(probe, "supports_pq_kex", pq_check)
    return calls


# ---------- read_targets ----------

def test_read_targets(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text(
        "# 注释\n\n[科技]\nGoogle.com\n  github.com   # 行尾注释\n"
        "[金融]\nhttps://www.chase.com/personal\ngoogle.com\nlocalhost:8443\n",
        encoding="utf-8",
    )
    assert scan.read_targets(str(f)) == ["google.com", "github.com", "www.chase.com", "localhost:8443"]


def test_read_targets_rejects_bad_line(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("google.com\nnot a domain\n", encoding="utf-8")
    with pytest.raises(ValueError, match="第 2 行"):
        scan.read_targets(str(f))


# ---------- scan_one：不联网 ----------

def test_pq_site(monkeypatch):
    install(monkeypatch, OK, OK, make_info(days=84))
    row = scan.scan_one("example.com")
    assert list(row) == scan.COLUMNS
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", row.pop("scanned_at"))
    assert row == {
        "host": "example.com", "category": "", "tls13": True, "pq_kex": True,
        "key_type": "EC", "key_bits": 256, "curve": "secp256r1",
        "cert_lifetime_days": 84, "days_left": 73, "issuer": "CN=Test CA",
        "score": 95, "grade": "A", "error": "",
    }


@pytest.mark.parametrize("pq", [REFUSED, CLOSED], ids=["alert", "closed"])
def test_clear_refusal_is_not_an_error(monkeypatch, pq):
    # TLS 1.3 握手成功，只给后量子组时服务器回 alert 或直接关连接：明确不支持，不算出错
    install(monkeypatch, OK, pq, make_info(days=90))
    row = scan.scan_one("example.com")
    assert (row["tls13"], row["pq_kex"], row["score"], row["grade"]) == (True, False, 45, "C")
    assert row["error"] == ""


def test_pq_timeout_is_recorded(monkeypatch):
    install(monkeypatch, OK, TIMEOUT, make_info(days=90))
    row = scan.scan_one("example.com")
    assert (row["pq_kex"], row["score"]) == (False, 45)
    assert row["error"] == "后量子握手：超时（10 秒）"


def test_no_tls13_skips_pq_handshake(monkeypatch):
    calls = install(monkeypatch, NO_TLS13, OK, make_info(days=199, key_type="RSA", bits=2048, curve=None))
    row = scan.scan_one("example.com")
    assert calls == ["cert", "tls13"]
    assert (row["tls13"], row["pq_kex"], row["curve"], row["score"], row["grade"]) == (False, False, "", 13, "D")
    assert row["error"] == ""


def test_tls13_closed_is_recorded(monkeypatch):
    # 第一次握手服务器就直接关连接：说不清是不支持 TLS 1.3 还是别的原因，记下来待复查
    install(monkeypatch, CLOSED, OK, make_info(days=90))
    row = scan.scan_one("example.com")
    assert (row["tls13"], row["score"]) == (False, 25)
    assert row["error"].startswith("TLS 1.3 握手：")


def test_cert_failure_still_scores_handshake(monkeypatch):
    install(monkeypatch, OK, OK, ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number"))
    row = scan.scan_one("example.com")
    assert (row["tls13"], row["pq_kex"], row["key_type"], row["score"], row["grade"]) == (True, True, "", 70, "B")
    assert row["error"].startswith("证书：")


@pytest.mark.parametrize(
    "exc, reason",
    [
        (socket.gaierror(8, "nodename nor servname provided, or not known"), "域名解析失败"),
        (TimeoutError("timed out"), "超时"),
        (ConnectionRefusedError(61, "Connection refused"), "拒绝连接"),
    ],
)
def test_unreachable_host_gets_no_score(monkeypatch, exc, reason):
    calls = install(monkeypatch, OK, OK, exc)
    row = scan.scan_one("example.com")
    assert calls == ["cert"]  # 连不上就不再握手
    assert (row["tls13"], row["score"], row["grade"]) == ("", "", "")
    assert row["error"] == f"连不上：{reason}"


def test_nothing_worked_gets_no_score(monkeypatch):
    install(monkeypatch, TIMEOUT, OK, ssl.SSLError(1, "handshake failed"))
    row = scan.scan_one("example.com")
    assert row["score"] == ""
    assert "证书：" in row["error"] and "TLS 1.3 握手：超时" in row["error"]


def test_server_that_only_refuses_scores_zero(monkeypatch):
    # 取不到证书，但服务器明确拒绝了 TLS 1.3：连得上，照常打分（0 分），证书的问题记进 error
    install(monkeypatch, NO_TLS13, OK, ssl.SSLError(1, "handshake failed"))
    row = scan.scan_one("example.com")
    assert (row["tls13"], row["pq_kex"], row["score"], row["grade"]) == (False, False, 0, "D")
    assert row["error"].startswith("证书：")


def test_port_goes_into_host_column(monkeypatch):
    install(monkeypatch, OK, OK, make_info())
    assert scan.scan_one("localhost", 8443)["host"] == "localhost:8443"


# ---------- scan_file：不联网 ----------

def fake_row(host, **kw):
    row = dict.fromkeys(scan.COLUMNS, "")
    row.update(host=host, tls13=True, pq_kex=False, key_type="EC", key_bits=256,
               cert_lifetime_days=90, score=45, grade="C")
    row.update(kw)
    return row


@pytest.fixture
def offline(monkeypatch):
    """不找 OpenSSL、不真的等待；返回记录下来的 sleep 秒数。"""
    sleeps = []
    monkeypatch.setattr(probe, "find_openssl", lambda: "openssl")
    monkeypatch.setattr(scan.time, "sleep", sleeps.append)
    return sleeps


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_scan_file_writes_every_row_and_keeps_going(monkeypatch, tmp_path, offline, capsys):
    targets = tmp_path / "t.txt"
    targets.write_text("a.com\n[金融]\nboom.com\nlocalhost:8443\n", encoding="utf-8")
    seen = []

    def fake_scan_one(host, port=443):
        seen.append((host, port))
        if host == "boom.com":
            raise RuntimeError("炸了")
        return fake_row(host if port == 443 else f"{host}:{port}")

    monkeypatch.setattr(scan, "scan_one", fake_scan_one)
    out = tmp_path / "results.csv"
    scan.scan_file(str(targets), str(out), delay=0)

    assert seen == [("a.com", 443), ("boom.com", 443), ("localhost", 8443)]
    rows = read_csv(out)
    assert list(rows[0]) == scan.COLUMNS
    assert [(r["host"], r["category"]) for r in rows] == [("a.com", ""), ("boom.com", "金融"), ("localhost:8443", "金融")]
    assert rows[1]["score"] == "" and "炸了" in rows[1]["error"]  # 出错的也有一行，原因写明
    assert offline == [1.0, 1.0]  # 3 个域名之间等 2 次；delay=0 也至少 1 秒
    assert "扫完 3 个，1 个没测成" in capsys.readouterr().out


def test_scan_file_checks_openssl_before_scanning(monkeypatch, tmp_path, offline):
    def no_openssl():
        raise RuntimeError("需要 OpenSSL 3.5 以上")

    monkeypatch.setattr(probe, "find_openssl", no_openssl)
    monkeypatch.setattr(scan, "scan_one", lambda host, port=443: pytest.fail("不该开始扫描"))
    targets = tmp_path / "t.txt"
    targets.write_text("a.com\n", encoding="utf-8")
    out = tmp_path / "results.csv"
    with pytest.raises(RuntimeError):
        scan.scan_file(str(targets), str(out))
    assert not out.exists()


def test_command_line(monkeypatch, tmp_path, offline):
    monkeypatch.setattr(scan, "scan_one", lambda host, port=443: fake_row(host))
    targets = tmp_path / "t.txt"
    targets.write_text("a.com\nb.com\n", encoding="utf-8")
    out = tmp_path / "results.csv"
    assert main(["scan", str(targets), "-o", str(out)]) == 0
    assert [r["host"] for r in read_csv(out)] == ["a.com", "b.com"]


# ---------- 真的连一下：关着的端口、三台本地测试服务器 ----------

def test_closed_port_is_recorded():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    row = scan.scan_one("localhost", port)
    assert row["score"] == ""
    assert row["error"] == "连不上：拒绝连接"


def _port_open(port):
    try:
        with socket.create_connection(("localhost", port), timeout=1):
            return True
    except OSError:
        return False


needs_servers = pytest.mark.skipif(
    not all(_port_open(p) for p in (8443, 8444, 8445)),
    reason="本地测试服务器没开：另开终端跑 bash tests/local_servers.sh",
)

# 测试证书是 P-256、30 天：证书两项共 30 分
LOCAL = [(8443, True, True, 100, "A"), (8444, True, False, 50, "C"), (8445, False, False, 30, "D")]


@needs_servers
@pytest.mark.parametrize("port, tls13, pq, total, grade", LOCAL)
def test_scan_one_local_servers(port, tls13, pq, total, grade):
    row = scan.scan_one("localhost", port)
    assert (row["tls13"], row["pq_kex"], row["score"], row["grade"]) == (tls13, pq, total, grade)
    assert (row["key_type"], row["key_bits"], row["cert_lifetime_days"]) == ("EC", 256, 30)
    assert row["error"] == ""


@needs_servers
def test_scan_file_local_servers(tmp_path):
    targets = tmp_path / "local.txt"
    targets.write_text("[本地]\nlocalhost:8443\nlocalhost:8444\nlocalhost:8445\n", encoding="utf-8")
    out = tmp_path / "results.csv"
    scan.scan_file(str(targets), str(out))
    rows = read_csv(out)
    assert [(r["host"], r["category"], r["score"], r["grade"]) for r in rows] == [
        ("localhost:8443", "本地", "100", "A"),
        ("localhost:8444", "本地", "50", "C"),
        ("localhost:8445", "本地", "30", "D"),
    ]
