"""检测服务（pqready/service.py）的测试。

前面的不联网：数据库的答复、检测本身、时钟都换成假的。
最后一组连本地测试服务器，用真的 OpenSSL 走完整条链路（要先另开终端跑 bash tests/local_servers.sh），没开会被跳过。
"""

import base64
import io
import json
import logging
import socket
import threading
import time
import urllib.error
import urllib.request
from wsgiref.simple_server import WSGIRequestHandler, make_server
from wsgiref.util import setup_testing_defaults
from wsgiref.validate import validator

import pytest

from pqready import guard, probe, scan, service, site
from pqready.__main__ import main
from pqready.scan import COLUMNS
from pqready.service import Limits, Service

URL = "https://abcdefghijklmnop.supabase.co"
KEY = "sb_publishable_abcdefghij1234567890"
ORIGIN = "https://linke090605.github.io"
ALICE = "11111111-1111-4111-8111-111111111111"
BOB = "22222222-2222-4222-8222-222222222222"
WALL = 1_800_000_000.0  # 假的“现在几点”


def b64(data) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def make_token(sub=ALICE, exp=WALL + 3600, **more) -> str:
    return ".".join([b64({"alg": "ES256", "typ": "JWT"}), b64({"sub": sub, "exp": exp, "role": "authenticated", **more}), "c2lnbmF0dXJl"])


def measured(host, **fields):
    """scan_one 测出结果时返回的一行：值是 Python 的类型（True、95），不是 CSV 里的文字。"""
    r = dict.fromkeys(COLUMNS, "")
    r.update(
        host=host, scanned_host=host, ip="93.184.216.34", http_status=200, cdn="Cloudflare", tls13=True, tls_version="TLSv1.3",
        pq_kex=True, pq_group="X25519MLKEM768", default_group="X25519MLKEM768", sig_alg="ecdsa_secp256r1_sha256",
        key_type="EC", key_bits=256, curve="secp256r1", cert_lifetime_days=90, days_left=60,
        issuer="CN=WE1,O=Google Trust Services,C=US", chain="EC 256 / EC 384", score=95, grade="A", tls13_how="ok", pq_how="ok",
        scanned_at="2026-12-16T20:30:00Z",
    )
    r.update(fields)
    return r


def unreachable(host):
    r = dict.fromkeys(COLUMNS, "")
    r.update(host=host, error="连不上：超时", scanned_at="2026-12-16T20:30:00Z")
    return r


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


class Database:
    """假的 Supabase：记下每次核对，按令牌给出答复。默认是“令牌有效，在名单里”。"""

    def __init__(self):
        self.calls, self.answers, self.default = [], {}, (200, b"true")

    def __call__(self, url, headers, body, timeout):
        self.calls.append((url, dict(headers), body))
        return self.answers.get(headers["Authorization"].removeprefix("Bearer "), self.default)


class World:
    """一套假的环境加上一个服务。checks 记下真的去检测了哪些域名。"""

    def __init__(self, **limits):
        self.clock, self.db, self.checks, self.rows = Clock(), Database(), [], {}
        self.wall = WALL
        self.app = Service(URL, KEY, [ORIGIN], limits=Limits(**limits), check=self.check, post=self.db,
                           clock=self.clock, now=lambda: self.wall, openssl="OpenSSL 3.5.10")

    def check(self, host):
        self.checks.append(host)
        answer = self.rows.get(host)
        if isinstance(answer, Exception):
            raise answer
        return answer or measured(host)

    def call(self, method="POST", path="/v1/check", *, host="example.com", token="", body=None, origin=ORIGIN, **environ_extra):
        if token == "":
            token = make_token()
        if body is None and method == "POST":
            body = {"host": host}
        raw = b"" if body is None else body if isinstance(body, bytes) else json.dumps(body).encode()
        environ = {"REQUEST_METHOD": method, "PATH_INFO": path, "SCRIPT_NAME": "", "QUERY_STRING": "", "wsgi.input": io.BytesIO(raw)}
        setup_testing_defaults(environ)
        if raw:
            environ["CONTENT_LENGTH"] = str(len(raw))
            environ["CONTENT_TYPE"] = "application/json"
        if origin:
            environ["HTTP_ORIGIN"] = origin
        if token:
            environ["HTTP_AUTHORIZATION"] = "Bearer " + token
        environ.update(environ_extra)
        seen = {}

        def start_response(status, headers, exc_info=None):
            seen.update(status=int(status.split()[0]), headers=headers)

        chunks = validator(self.app)(environ, start_response)  # validator：顺便检查有没有违反 WSGI 的规定
        raw_out = b"".join(chunks)
        chunks.close()
        return Reply(seen["status"], seen["headers"], raw_out)


class Reply:
    def __init__(self, status, headers, raw):
        self.status, self.pairs, self.raw = status, headers, raw
        self.headers = {k.lower(): v for k, v in headers}
        self.json = json.loads(raw) if raw else None

    @property
    def error(self):
        return self.json.get("error") if self.json else None


@pytest.fixture
def world():
    w = World()
    yield w
    w.app.close()


# ---------- 正常的一次检测 ----------

def test_a_check_returns_the_public_fields(world):
    r = world.call(host="example.com")
    assert r.status == 200 and r.json["ok"] is True and r.json["cached"] is False
    result = r.json["result"]
    assert result["h"] == "example.com" and result["s"] == 0 and result["g"] == "A" and result["sc"] == 95
    assert result["pts"] == [50, 20, 15, 10] and result["pg"] == "X25519MLKEM768" and result["tv"] == "1.3"
    assert result["iss"] == "Google Trust Services" and result["life"] == 90 and result["at"] == "2026-12-16 20:30"
    assert world.checks == ["example.com"]


def test_the_result_is_the_same_record_the_public_page_shows(world):
    """检测服务给的，和公开网页里每个网站的那条记录，是同一个函数做出来的。"""
    row = measured("example.com", ip="93.184.216.34", ip_skipped="93.184.216.35 93.184.216.36")
    as_csv_text = site._Row({k: str(v) for k, v in row.items()})
    assert service.public_result(row) == site.site_fields(as_csv_text)
    assert service.public_result(row)["skip"] == 2


def test_the_address_that_was_measured_is_not_given_out(world):
    world.rows["example.com"] = measured("example.com", ip="93.184.216.34", ip_skipped="93.184.216.35")
    r = world.call()
    assert b"93.184.216" not in r.raw


def test_a_site_that_could_not_be_reached_is_still_an_answer(world):
    world.rows["down.example.org"] = unreachable("down.example.org")
    r = world.call(host="down.example.org")
    assert r.status == 200 and r.json["result"]["s"] == 3
    assert r.json["result"]["err"] == "连不上：超时" and r.json["result"]["err_en"] == "could not connect: timed out"


@pytest.mark.parametrize("typed, host", [
    ("Example.COM", "example.com"), ("https://example.com/login?next=1", "example.com"), ("example.com:8443", "example.com"),
    ("  example.com.  ", "example.com"), ("例子.中国", "xn--fsqu00a.xn--fiqs8s"),
])
def test_what_people_type_is_cleaned_up_first(world, typed, host):
    assert world.call(host=typed).json["result"]["h"] == host
    assert world.checks == [host]


def test_replies_are_json_and_never_cached_by_browsers(world):
    r = world.call()
    assert r.headers["content-type"] == "application/json; charset=utf-8"
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"
    assert int(r.headers["content-length"]) == len(r.raw)


# ---------- 谁能用 ----------

def test_the_database_is_asked_with_the_callers_own_token(world):
    token = make_token()
    world.call(token=token)
    (url, headers, body), = world.db.calls
    assert url == URL + "/rest/v1/rpc/is_invited" and body == b"{}"
    assert headers == {"apikey": KEY, "Authorization": "Bearer " + token, "Content-Type": "application/json"}


@pytest.mark.parametrize("token", [
    None, "abc", "a.b", "a.b.c.d", "not a token", "a.b.c",
    make_token(sub="alice"), make_token(sub=""), make_token(sub=None), make_token(sub="ABCDEF11-1111-4111-8111-111111111111"),
    make_token(exp="soon"), make_token(exp=None), make_token(exp=True), make_token(exp=float("inf")),
    make_token(exp=WALL - 1), make_token(exp=WALL),
    ".".join([b64({}), b64([1, 2]), "sig"]), ".".join([b64({}), "!!!!", "sig"]), "x" * 5000,
])
def test_tokens_that_cannot_be_valid_are_turned_away_without_asking_the_database(world, token):
    r = world.call(token=token)
    assert (r.status, r.error) == (401, "unauthorized")
    assert world.db.calls == [] and world.checks == []


@pytest.mark.parametrize("answer", [(401, b'{"code":"PGRST301","message":"JWT expired"}'), (403, b"{}")])
def test_a_token_the_database_rejects(world, answer):
    world.db.default = answer
    r = world.call()
    assert (r.status, r.error) == (401, "unauthorized") and world.checks == []


def test_signed_in_but_not_on_the_list(world):
    world.db.default = (200, b"false")
    r = world.call()
    assert (r.status, r.error) == (403, "not_invited") and world.checks == []


@pytest.mark.parametrize("answer", [(0, b""), (500, b"oops"), (503, b""), (200, b"not json"), (200, b'"true"'), (200, b"1"), (200, b"null"), (404, b"{}")])
def test_when_the_database_cannot_answer_nobody_gets_in(world, answer):
    world.db.default = answer
    r = world.call()
    assert (r.status, r.error) == (502, "auth_unavailable") and world.checks == []


def test_only_the_scheme_bearer_counts(world):
    token = make_token()
    assert world.call(token=None, HTTP_AUTHORIZATION="Basic " + token).status == 401
    assert world.call(token=None, HTTP_AUTHORIZATION=token).status == 401
    assert world.call(token=None, HTTP_AUTHORIZATION="bearer " + token).status == 200


def test_the_answer_is_remembered_for_a_minute(world):
    token = make_token()
    world.call(token=token, host="a.example.org")
    world.clock.t += 59
    world.call(token=token, host="b.example.org")
    assert len(world.db.calls) == 1
    world.clock.t += 2
    world.call(token=token, host="c.example.org")
    assert len(world.db.calls) == 2


def test_a_remembered_token_stops_working_when_it_expires(world):
    token = make_token(exp=WALL + 30)
    assert world.call(token=token).status == 200
    world.wall += 31
    world.clock.t += 31
    r = world.call(token=token, host="other.example.org")
    assert (r.status, r.error) == (401, "unauthorized") and world.checks == ["example.com"]


def test_a_token_is_not_remembered_past_its_own_expiry(world):
    token = make_token(exp=WALL + 10)
    world.call(token=token, host="a.example.org")
    world.clock.t += 11  # 记住的那一条到期了；这时令牌本身还差一点才过期（墙上的钟没动）
    world.call(token=token, host="b.example.org")
    assert len(world.db.calls) == 2


def test_not_being_invited_is_remembered_too(world):
    world.db.default = (200, b"false")
    token = make_token(sub=BOB)
    assert [world.call(token=token).status for _ in range(5)] == [403] * 5
    assert len(world.db.calls) == 1


def test_one_persons_answer_is_not_used_for_another(world):
    world.db.answers[make_token(sub=BOB)] = (200, b"false")
    assert world.call(token=make_token(sub=ALICE)).status == 200
    assert world.call(token=make_token(sub=BOB)).status == 403
    assert world.call(token=make_token(sub=ALICE)).status == 200


def test_a_flood_of_made_up_tokens_cannot_exhaust_the_database():
    w = World(auth_per_minute=5)
    try:
        w.db.default = (401, b"{}")
        replies = [w.call(token=make_token(sub=f"{n:08d}-1111-4111-8111-111111111111")) for n in range(8)]
        assert [r.status for r in replies] == [401] * 5 + [503] * 3
        assert replies[-1].error == "busy" and replies[-1].json["retry_after"] == 10
        assert len(w.db.calls) == 5
        w.clock.t += 61
        assert w.call(token=make_token(sub=ALICE)).status == 401 and len(w.db.calls) == 6
    finally:
        w.app.close()


# ---------- 检测什么 ----------

@pytest.mark.parametrize("typed", ["", "localhost", "127.0.0.1", "http://10.0.0.1/", "[::1]", "printer.local", "a b.com", "example", None, 5, ["a.com"], {"x": 1}])
def test_what_is_not_a_public_domain_is_not_checked(world, typed):
    r = world.call(body={"host": typed})
    assert (r.status, r.error) == (400, "bad_host") and world.checks == []
    assert world.db.calls == []  # 域名不对的，连登录都不用核对


@pytest.mark.parametrize("reason, code", [("address", "not_public"), ("port", "port")])
def test_a_name_that_leads_somewhere_private(world, reason, code):
    world.rows["evil.example.org"] = guard.Refused(reason, "evil.example.org")
    r = world.call(host="evil.example.org")
    assert (r.status, r.error) == (422, code)
    r = world.call(host="evil.example.org")  # 拒绝的不进缓存：下一次照样从头核对
    assert r.status == 422 and world.checks == ["evil.example.org"] * 2


@pytest.mark.parametrize("body", [b"", b"{", b"[]", b'"example.com"', b"null", b"\xff\xfe", b"host=example.com"])
def test_a_body_that_is_not_a_json_object(world, body):
    r = world.call(body=body)
    assert (r.status, r.error) == (400, "bad_request") and world.checks == []


def test_a_body_that_is_too_large(world):
    r = world.call(body=json.dumps({"host": "example.com", "pad": "x" * 3000}).encode())
    assert (r.status, r.error) == (413, "too_large")
    with pytest.raises(service.ApiError) as e:  # 长度写得不是数字（正经的服务器不会把这种请求交进来）
        service._json_body({"CONTENT_LENGTH": "abc", "wsgi.input": io.BytesIO(b"{}")})
    assert (e.value.status, e.value.code) == (400, "bad_request")


def test_the_real_check_only_connects_to_public_addresses_and_does_not_retry(monkeypatch):
    seen = {}
    monkeypatch.setattr(scan, "scan_one", lambda host, port=443, **kw: seen.update(host=host, port=port, **kw) or {})
    service.check_host("example.com")
    assert seen == {"host": "example.com", "port": 443, "guard": guard.public_only, "retry": False}
    assert Service(URL, KEY, [ORIGIN])._check is service.check_host


# ---------- 缓存、限速、排队、时限 ----------

def test_the_same_site_is_not_measured_twice_within_ten_minutes(world):
    world.call(host="example.com")
    world.clock.t += 599
    r = world.call(host="example.com", token=make_token(sub=BOB))
    assert r.status == 200 and r.json["cached"] is True and r.json["age"] == 599
    assert r.json["result"]["g"] == "A" and world.checks == ["example.com"]
    world.clock.t += 1
    assert world.call(host="example.com").json["cached"] is False
    assert world.checks == ["example.com", "example.com"]


def test_a_failed_measurement_is_only_kept_for_a_minute(world):
    world.rows["down.example.org"] = unreachable("down.example.org")
    world.call(host="down.example.org")
    world.clock.t += 59
    assert world.call(host="down.example.org").json["cached"] is True
    world.clock.t += 1
    assert world.call(host="down.example.org").json["cached"] is False


def test_the_cache_does_not_grow_without_bound():
    w = World(cache_size=3, per_minute=100)
    try:
        for n in range(5):
            w.call(host=f"site{n}.example.org")
        assert list(w.app._cache) == ["site2.example.org", "site3.example.org", "site4.example.org"]
    finally:
        w.app.close()


def test_ten_checks_a_minute_per_person(world):
    for n in range(10):
        assert world.call(host=f"site{n}.example.org").status == 200
    world.clock.t += 20
    r = world.call(host="one-more.example.org")
    assert (r.status, r.error) == (429, "rate_limited")
    assert r.json["retry_after"] == 40 and r.headers["retry-after"] == "40"
    assert world.call(host="site3.example.org").json["cached"] is True  # 缓存里有的不占次数
    assert world.call(host="other.example.org", token=make_token(sub=BOB)).status == 200  # 别人不受影响
    world.clock.t += 40
    assert world.call(host="one-more.example.org").status == 200
    assert "one-more.example.org" in world.checks and world.checks.count("one-more.example.org") == 1


def test_a_daily_limit_per_person():
    w = World(per_minute=1000, per_day=5)
    try:
        for n in range(5):
            assert w.call(host=f"site{n}.example.org").status == 200
            w.clock.t += 3600
        r = w.call(host="again.example.org")
        assert (r.status, r.error) == (429, "rate_limited") and r.json["retry_after"] == 86400 - 5 * 3600
        w.clock.t += 86400 - 5 * 3600
        assert w.call(host="again.example.org").status == 200
    finally:
        w.app.close()


def test_people_who_have_not_come_for_a_day_are_forgotten():
    w = World()
    try:
        w.call(token=make_token(sub=ALICE))
        w.clock.t += 86400
        w.wall += 60
        w.call(token=make_token(sub=BOB), host="b.example.org")
        assert list(w.app._hits) == [BOB]
    finally:
        w.app.close()


class Gate:
    """让假的检测停在半路，等测试放行。"""

    def __init__(self, world):
        self.started, self.release, self.world = threading.Semaphore(0), threading.Event(), world
        world.app._check = self.check

    def check(self, host):
        self.world.checks.append(host)
        self.started.release()
        assert self.release.wait(10), "测试忘了放行"
        return measured(host)


def in_thread(fn, *args, **kw):
    box = {}
    t = threading.Thread(target=lambda: box.update(reply=fn(*args, **kw)), daemon=True)
    t.start()
    return t, box


def test_two_requests_for_the_same_site_share_one_measurement(world):
    gate = Gate(world)
    joined = threading.Event()
    start = world.app._start

    def start_and_tell(host):
        future = start(host)
        if world.checks:  # 第二个请求：检测已经在跑了
            joined.set()
        return future

    t1, first = in_thread(world.call, host="example.com")
    assert gate.started.acquire(timeout=5)
    world.app._start = start_and_tell
    t2, second = in_thread(world.call, host="example.com", token=make_token(sub=BOB))
    assert joined.wait(5)
    gate.release.set()
    t1.join(5), t2.join(5)
    assert first["reply"].status == second["reply"].status == 200
    assert first["reply"].json["result"] == second["reply"].json["result"]
    assert world.checks == ["example.com"]


def test_when_the_queue_is_full_people_are_asked_to_come_back():
    w = World(workers=1, waiting=1, per_minute=3)
    gate = Gate(w)
    try:
        t1, first = in_thread(w.call, host="a.example.org")
        assert gate.started.acquire(timeout=5)
        t2, second = in_thread(w.call, host="b.example.org")
        deadline = time.monotonic() + 5
        while len(w.app._running) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        for host in ("c.example.org", "d.example.org"):
            r = w.call(host=host)
            assert (r.status, r.error, r.json["retry_after"]) == (503, "busy", 10)
        gate.release.set()
        t1.join(5), t2.join(5)
        assert first["reply"].status == second["reply"].status == 200
        # 没排上队的那两次不算次数：这一分钟的第 3 次还能测，第 4 次才被限速
        assert w.call(host="e.example.org").status == 200
        assert w.call(host="f.example.org").status == 429
        assert w.checks == ["a.example.org", "b.example.org", "e.example.org"]
    finally:
        gate.release.set()
        w.app.close()


def test_a_slow_site_gets_an_answer_within_the_budget_and_the_result_is_kept():
    w = World(budget=0.15)
    gate = Gate(w)
    try:
        began = time.monotonic()
        r = w.call(host="slow.example.org")
        assert (r.status, r.error) == (504, "timeout") and time.monotonic() - began < 3
        gate.release.set()
        deadline = time.monotonic() + 5
        while w.app._running and time.monotonic() < deadline:
            time.sleep(0.01)
        r = w.call(host="slow.example.org")
        assert r.status == 200 and r.json["cached"] is True and w.checks == ["slow.example.org"]
    finally:
        gate.release.set()
        w.app.close()


def test_an_unexpected_error_says_nothing_about_itself(world, caplog):
    world.rows["odd.example.org"] = RuntimeError("secret path /srv/app and 10.1.2.3")
    with caplog.at_level(logging.ERROR, logger="pqready.service"):
        r = world.call(host="odd.example.org")
    assert (r.status, r.json) == (500, {"ok": False, "error": "internal"})
    assert "secret path" in caplog.text  # 细节在日志里
    assert world.call(host="fine.example.org").status == 200  # 服务还活着
    assert world.call(host="odd.example.org").status == 500 and world.checks.count("odd.example.org") == 2


def test_an_error_anywhere_else_says_nothing_either(world, caplog):
    """不是检测本身出的错（这里让核对登录那一步抛异常）：照样只说“内部错误”，细节进日志。"""
    def broken(url, headers, body, timeout):
        raise RuntimeError("database password is hunter2")

    world.app._post = broken
    with caplog.at_level(logging.ERROR, logger="pqready.service"):
        r = world.call()
    assert (r.status, r.json) == (500, {"ok": False, "error": "internal"}) and b"hunter2" not in r.raw
    assert "hunter2" in caplog.text and world.checks == []
    assert r.headers["access-control-allow-origin"] == ORIGIN  # 网页读得到这个答复，才能显示“服务出了点问题”


def test_a_builtin_timeout_inside_the_check_is_an_error_not_a_still_running(world):
    world.rows["odd.example.org"] = TimeoutError("socket timed out")
    r = world.call(host="odd.example.org")
    assert (r.status, r.error) == (500, "internal")


# ---------- 只有项目的网页能调用 ----------

def test_preflight_from_the_site(world):
    r = world.call("OPTIONS", token=None, HTTP_ACCESS_CONTROL_REQUEST_METHOD="POST", HTTP_ACCESS_CONTROL_REQUEST_HEADERS="authorization,content-type")
    assert r.status == 204 and r.raw == b""
    assert r.headers["access-control-allow-origin"] == ORIGIN
    assert r.headers["access-control-allow-methods"] == "POST"
    assert r.headers["access-control-allow-headers"] == "authorization, content-type"
    assert r.headers["access-control-max-age"] == "600" and r.headers["vary"] == "Origin"
    assert "content-length" not in r.headers and "content-type" not in r.headers
    assert world.db.calls == []


def test_replies_to_the_site_can_be_read_by_it_including_errors(world):
    assert world.call().headers["access-control-allow-origin"] == ORIGIN
    assert world.call(token=None).headers["access-control-allow-origin"] == ORIGIN
    assert world.call(host="localhost").headers["access-control-allow-origin"] == ORIGIN
    assert "access-control-allow-methods" not in world.call().headers


@pytest.mark.parametrize("origin", [
    "https://evil.example", "http://linke090605.github.io", "https://linke090605.github.io.evil.example",
    "https://linke090605.github.io:8443", "null", "https://LINKE090605.github.io", "",
])
def test_other_websites_are_turned_away(world, origin):
    for method in ("POST", "OPTIONS"):
        r = world.call(method, origin=None, HTTP_ORIGIN=origin)
        assert (r.status, r.error) == (403, "origin")
        assert "access-control-allow-origin" not in r.headers
    assert world.checks == [] and world.db.calls == []


def test_programs_without_an_origin_still_need_a_token(world):
    assert world.call(origin=None).status == 200  # 命令行工具不带 Origin：登录和名单照样要核对
    assert "access-control-allow-origin" not in world.call(origin=None).headers
    assert world.call(origin=None, token=None).status == 401


def test_origins_must_be_exact():
    for bad in ("*", "https://*.github.io", "linke090605.github.io", "https://linke090605.github.io/pq-ready", "https://a.example/"):
        with pytest.raises(ValueError):
            Service(URL, KEY, [bad])
    Service(URL, KEY, ["https://a.example", "http://localhost:8000"]).close()


def test_the_service_refuses_to_hold_a_secret_key():
    with pytest.raises(site.ConfigError):
        Service(URL, "sb_secret_abcdefghij1234567890", [ORIGIN])
    with pytest.raises(site.ConfigError):
        Service("https://example.com", KEY, [ORIGIN])


# ---------- 其他地址 ----------

def test_health(world):
    r = world.call("GET", "/healthz", token=None)
    assert r.status == 200 and r.json == {"ok": True, "service": "pq-ready", "version": "0.1.0", "openssl": "OpenSSL 3.5.10"}
    assert r.headers["access-control-allow-origin"] == ORIGIN  # 网页可以提前叫醒服务
    r = world.call("HEAD", "/healthz", token=None)
    assert r.status == 200 and r.raw == b"" and int(r.headers["content-length"]) > 0
    assert world.call("POST", "/healthz").status == 405


@pytest.mark.parametrize("method, path, status, code", [
    ("GET", "/", 404, "not_found"), ("GET", "/v1/check/", 404, "not_found"), ("POST", "/v1/checks", 404, "not_found"),
    ("GET", "/v1/check", 405, "method"), ("DELETE", "/v1/check", 405, "method"), ("PUT", "/v1/check", 405, "method"),
    ("GET", "/../etc/passwd", 404, "not_found"), ("GET", "/healthz/", 404, "not_found"),
])
def test_everything_else(world, method, path, status, code):
    r = world.call(method, path)
    assert (r.status, r.error) == (status, code) and world.checks == []


# ---------- 日志 ----------

def test_each_request_leaves_one_line_without_the_token(world, caplog):
    token = make_token()
    with caplog.at_level(logging.INFO, logger="pqready.service"):
        world.call(token=token, host="example.com")
        world.call(token=token, host="example.com")
        world.call(token=None, host="example.com")
        world.call("GET", "/healthz", token=None)
    lines = [json.loads(r.getMessage()) for r in caplog.records]
    assert [(e["m"], e["p"], e["s"]) for e in lines] == [("POST", "/v1/check", 200), ("POST", "/v1/check", 200), ("POST", "/v1/check", 401)]
    assert lines[0]["h"] == "example.com" and lines[0]["u"] == ALICE[:8] and lines[0]["r"] == "A" and "c" not in lines[0]
    assert lines[1]["c"] == 1 and lines[2]["e"] == "unauthorized" and "u" not in lines[2]
    assert all(isinstance(e["ms"], int) and e["t"].endswith("Z") for e in lines)
    assert token not in caplog.text and token.split(".")[2] not in caplog.text and KEY not in caplog.text


# ---------- 启动 ----------

class FakeRun:
    stdout = "OpenSSL 3.5.10 1 Dec 2026 (Library: OpenSSL 3.5.10 1 Dec 2026)\n"


def fake_openssl(monkeypatch):
    monkeypatch.setattr(probe, "pq_groups", lambda: ("X25519MLKEM768",))
    monkeypatch.setattr(probe, "find_openssl", lambda: "openssl")
    monkeypatch.setattr(service.subprocess, "run", lambda *a, **k: FakeRun)


def test_startup_from_environment_variables(monkeypatch):
    fake_openssl(monkeypatch)
    app = service.from_env({"SUPABASE_URL": URL + "/", "SUPABASE_KEY": KEY, "PQ_ORIGINS": "https://a.example/, http://localhost:8000"})
    assert (app.supabase_url, app.supabase_key) == (URL, KEY)
    assert app.origins == {"https://a.example", "http://localhost:8000"} and app.openssl == "OpenSSL 3.5.10"
    app.close()


def test_startup_from_the_config_file_in_the_image(monkeypatch, tmp_path):
    fake_openssl(monkeypatch)
    (tmp_path / "site.config.json").write_text(json.dumps({"supabase_url": URL, "supabase_key": KEY, "api_url": "https://api.example.org"}))
    monkeypatch.chdir(tmp_path)
    app = service.from_env({})
    assert (app.supabase_url, app.supabase_key, app.origins) == (URL, KEY, {ORIGIN})
    app.close()
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"supabase_url": URL, "supabase_key": "sb_secret_abcdefghij1234567890"}))
    with pytest.raises(site.ConfigError):
        service.from_env({"PQ_CONFIG": str(other)})


def test_startup_fails_when_openssl_is_not_good_enough(monkeypatch):
    def too_old():
        raise RuntimeError("需要 OpenSSL 3.5 以上")

    monkeypatch.setattr(probe, "pq_groups", too_old)
    with pytest.raises(RuntimeError):
        service.from_env({"SUPABASE_URL": URL, "SUPABASE_KEY": KEY})


def test_startup_fails_without_any_configuration(monkeypatch, tmp_path):
    fake_openssl(monkeypatch)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(site.ConfigError):
        service.from_env({})


def test_the_serve_command(monkeypatch):
    seen = {}
    monkeypatch.setattr(service, "serve", lambda port, origins: seen.update(port=port, origins=origins))
    assert main(["serve", "--port", "9000", "--origin", "http://localhost:8000", "--origin", "https://a.example"]) == 0
    assert seen == {"port": 9000, "origins": ["http://localhost:8000", "https://a.example"]}
    assert main(["serve"]) == 0 and seen == {"port": 8080, "origins": None}


# ---------- 走真的 HTTP ----------

class Quiet(WSGIRequestHandler):
    def log_message(self, *args):
        pass


@pytest.fixture
def served(world):
    server = make_server("127.0.0.1", 0, world.app, handler_class=Quiet)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield world, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def http(method, url, headers=None, body=None):
    request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_over_a_real_socket(served):
    world, base = served
    status, headers, body = http("GET", base + "/healthz")
    assert status == 200 and json.loads(body)["ok"] is True

    status, headers, body = http("OPTIONS", base + "/v1/check", {"Origin": ORIGIN, "Access-Control-Request-Method": "POST"})
    assert status == 204 and body == b"" and headers["Access-Control-Allow-Origin"] == ORIGIN

    send = {"Origin": ORIGIN, "Authorization": "Bearer " + make_token(), "Content-Type": "application/json"}
    status, headers, body = http("POST", base + "/v1/check", send, json.dumps({"host": "Example.com"}).encode())
    assert status == 200 and json.loads(body)["result"]["h"] == "example.com" and headers["Access-Control-Allow-Origin"] == ORIGIN

    status, headers, body = http("POST", base + "/v1/check", {**send, "Origin": "https://evil.example"}, b'{"host":"example.com"}')
    assert status == 403 and json.loads(body) == {"ok": False, "error": "origin"}

    status, headers, body = http("POST", base + "/v1/check", {"Origin": ORIGIN, "Content-Type": "application/json"}, b'{"host":"example.com"}')
    assert status == 401 and json.loads(body)["error"] == "unauthorized"


# ---------- 整条链路：真的握手 ----------

def _port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


needs_servers = pytest.mark.skipif(
    not all(_port_open(p) for p in (8443, 8444, 8445)), reason="本地测试服务器没开：另开终端跑 bash tests/local_servers.sh"
)
LOCAL = {"pq.example.org": 8443, "classic.example.org": 8444, "old.example.org": 8445}


@needs_servers
def test_real_handshakes_through_the_service():
    """请求 → 排队 → 访问首页 → OpenSSL 握手 → 打分 → 回复，除了“只连公网地址”换成记账的假检查，其余都是真的。"""
    consulted = []

    def loopback_allowed(host, port, addresses):
        consulted.append((host, port, sorted({sockaddr[0] for _, sockaddr in addresses})))
        return addresses

    def check(host):
        return scan.scan_one("localhost", LOCAL[host], guard=loopback_allowed, retry=False)

    db = Database()
    app = Service(URL, KEY, [ORIGIN], check=check, post=db, limits=Limits(budget=90))
    world = World.__new__(World)
    world.app = app
    try:
        got = {name: world.call(host=name, token=make_token(exp=time.time() + 600)).json for name in LOCAL}
    finally:
        app.close()
    assert all(reply["ok"] and reply["cached"] is False for reply in got.values()), got

    pq, classic, old = (got[name]["result"] for name in LOCAL)
    assert (pq["s"], pq["pg"], pq["tv"], pq["g"]) == (0, "X25519MLKEM768", "1.3", "A") and pq["pts"][:2] == [50, 20]
    assert (classic["s"], classic["tv"], classic["dg"]) == (1, "1.3", "X25519") and classic["pts"][:2] == [0, 20]
    assert (old["s"], old["tv"]) == (2, "1.2") and old["pts"][:2] == [0, 0]
    assert all(r["kt"] == "EC" and r["kb"] == 256 for r in (pq, classic, old))
    assert pq["h"] == "localhost:8443" and "ip" not in pq
    # 每次访问都问过安全检查，问的时候给的是解析出来的本机地址
    assert {(host, port) for host, port, _ in consulted} == {("localhost", p) for p in LOCAL.values()}
    assert all(set(addresses) <= {"127.0.0.1", "::1"} for _, _, addresses in consulted)
