"""检测服务：登录并且在内测名单里的人，输入一个公网域名，当场检测，把结果还给网页。

    POST /v1/check   请求体 {"host": "example.com"}，请求头 Authorization: Bearer <登录后拿到的令牌>
    GET  /healthz    服务是不是活着（部署平台用它探活，网页用它提前把服务叫醒）

几条规矩：
- 只认 Supabase 签发的登录令牌，并且这个人要在内测名单里。核对的办法是带着他的令牌去调数据库里的
  is_invited()：令牌是假的或过期了，数据库会拒绝；不在名单里，它返回 false。所以这个服务手里只有
  公开的那把密钥（publishable key），没有任何能绕过权限检查的东西，也不往数据库里写。
- 只检测公网上的网站：见 guard.py，每一次连接之前都核对地址。
- 每人限速，同一个网站十分钟内不重复检测，同时检测的数量有上限，一次检测最多等一分钟。
- 浏览器里只有项目自己的网页能调用（CORS 只放行配置里的来源）。

这是一个标准的 WSGI 应用，只用 Python 标准库。正式运行用 gunicorn（见 Dockerfile），
在自己电脑上试用 python -m pqready serve。
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import math
import os
import re
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict, deque
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timezone

from . import __version__, guard, probe, scan, site

log = logging.getLogger("pqready.service")

MAX_BODY = 2048  # 请求体最多这么多字节：里面只有一个域名
MAX_TOKEN = 4096
_JWT = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_ORIGIN = re.compile(r"https?://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{1,5})?")


@dataclass(frozen=True)
class Limits:
    per_minute: int = 10  # 每人每分钟最多发起几次检测
    per_day: int = 200  # 每人每天最多几次
    workers: int = 3  # 同时检测几个网站
    waiting: int = 5  # 再多可以排几个；排不下就请人稍后再来
    budget: float = 60.0  # 一次请求最多等多久（秒）。超过了先答复“还没测完”，检测在后台继续，结果会进缓存
    cache_ttl: float = 600.0  # 测出结果的，同一个网站这么多秒内直接给上次的结果
    failed_ttl: float = 60.0  # 没测成的只记这么久：对方可能刚修好
    cache_size: int = 500
    auth_ttl: float = 60.0  # 核对过的登录状态记多久
    auth_per_minute: int = 60  # 每分钟最多去数据库核对几次登录（有人拿一堆假令牌来试时，不让它把数据库的额度用光）


class ApiError(Exception):
    """要直接答复给调用方的错误。code 是给网页看的短代号，网页按它显示对应的话。"""

    def __init__(self, status: int, code: str, retry_after: int | None = None):
        super().__init__(code)
        self.status, self.code, self.retry_after = status, code, retry_after


def http_post(url: str, headers: dict, body: bytes, timeout: float) -> tuple[int, bytes]:
    """发一个 POST，返回 (状态码, 响应体)。连不上返回 (0, b"")。"""
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(4096)
    except urllib.error.HTTPError as e:
        return e.code, e.read(4096)
    except (OSError, ValueError):
        return 0, b""


def check_host(host: str) -> dict:
    """检测一个网站（一行结果，见 scan.scan_one）。只连公网地址；连不上不重试，因为有人在等。"""
    return scan.scan_one(host, 443, guard=guard.public_only, retry=False)


def public_result(row: dict) -> dict:
    """把一行检测结果变成给网页的那份数据：和公开网页里每个网站的记录是同一批字段，不含 IP 地址。"""
    return site.site_fields(site._Row({k: "" if v is None else str(v) for k, v in row.items()}))


def token_claims(token: str) -> dict | None:
    """读出令牌里写的用户编号和到期时间。这一步不验签名，只是为了早点筛掉明显不对的；真假由数据库来判。"""
    if len(token) > MAX_TOKEN or not _JWT.fullmatch(token):
        return None
    middle = token.split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(middle + "=" * (-len(middle) % 4)))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(claims, dict):
        return None
    sub, exp = claims.get("sub"), claims.get("exp")
    if not isinstance(sub, str) or not _UUID.fullmatch(sub):
        return None
    if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(exp):
        return None
    return {"sub": sub, "exp": float(exp)}


class Service:
    """WSGI 应用。check、post、clock、now 可以换成假的，测试时不联网、不用真的等时间。"""

    def __init__(self, supabase_url: str, supabase_key: str, origins, *, limits: Limits = Limits(),
                 check=check_host, post=http_post, clock=time.monotonic, now=time.time, openssl: str = ""):
        self.supabase_url, self.supabase_key = site.check_supabase(supabase_url, supabase_key)
        self.origins = frozenset(origins)
        for origin in self.origins:
            if not _ORIGIN.fullmatch(origin):
                raise ValueError(f"来源写得不对：{origin!r}。应该是 https://example.github.io 这样，不带路径，也不能是 *")
        self.limits, self.openssl = limits, openssl
        self._check, self._post, self._clock, self._now = check, post, clock, now
        self._pool = ThreadPoolExecutor(max_workers=limits.workers, thread_name_prefix="check")
        self._lock = threading.Lock()
        self._running: dict[str, Future] = {}  # 正在测和排着队的：域名 → 结果
        self._cache: OrderedDict[str, tuple[float, float, dict]] = OrderedDict()  # 域名 → (测完的时刻, 记多久, 结果)
        self._known: OrderedDict[str, tuple[float, str, bool]] = OrderedDict()  # 令牌的哈希 → (记到什么时候, 用户编号, 在不在名单里)
        self._hits: dict[str, deque] = {}  # 用户编号 → 最近一天里每次检测的时刻
        self._asked: deque = deque()  # 最近一分钟里去数据库核对登录的时刻

    # ---------- 入口 ----------

    def __call__(self, environ, start_response):
        started = self._clock()
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "")
        origin = environ.get("HTTP_ORIGIN")
        note: dict = {}  # 这次请求要记进日志的东西
        status, payload, retry_after = 200, None, None
        try:
            if origin is not None and origin not in self.origins:
                raise ApiError(403, "origin")
            if path == "/healthz":
                if method not in ("GET", "HEAD"):
                    raise ApiError(405, "method")
                payload = {"ok": True, "service": "pq-ready", "version": __version__, "openssl": self.openssl}
            elif path == "/v1/check":
                if method == "OPTIONS":
                    status = 204
                elif method == "POST":
                    payload = self._check_request(environ, note)
                else:
                    raise ApiError(405, "method")
            else:
                raise ApiError(404, "not_found")
        except ApiError as e:
            status, retry_after = e.status, e.retry_after
            payload = {"ok": False, "error": e.code}
            if retry_after is not None:
                payload["retry_after"] = retry_after
            note["e"] = e.code
        except Exception:  # 意料之外的错误：细节只进日志，不告诉调用方
            log.exception("处理请求时出错")
            status, payload = 500, {"ok": False, "error": "internal"}
            note["e"] = "internal"

        body = b"" if payload is None else json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = [("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("Vary", "Origin")]
        if payload is not None:
            headers.append(("Content-Type", "application/json; charset=utf-8"))
        if status != 204:
            headers.append(("Content-Length", str(len(body))))
        if origin is not None and origin in self.origins:
            headers.append(("Access-Control-Allow-Origin", origin))
            if method == "OPTIONS":
                headers += [("Access-Control-Allow-Methods", "POST"), ("Access-Control-Allow-Headers", "authorization, content-type"),
                            ("Access-Control-Max-Age", "600")]
        if retry_after is not None:
            headers.append(("Retry-After", str(retry_after)))
        if path != "/healthz":  # 探活每隔几秒来一次，不记
            log.info(json.dumps({
                "t": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "m": method, "p": path[:40], "s": status,
                "ms": round((self._clock() - started) * 1000), **note,
            }, ensure_ascii=False))
        start_response(f"{status} {_REASONS.get(status, 'Error')}", headers)
        return [b"" if method == "HEAD" else body]

    # ---------- 一次检测请求 ----------

    def _check_request(self, environ, note: dict) -> dict:
        token = _bearer(environ)
        host = guard.clean_host(_json_body(environ).get("host"))
        if host is None:
            raise ApiError(400, "bad_host")
        note["h"] = host
        uid = self._who(token)
        note["u"] = uid[:8]

        hit = self._cached(host)
        if hit is not None:
            age, result = hit
            note.update(c=1, r=_brief(result))
            return {"ok": True, "result": result, "cached": True, "age": age}

        self._count(uid)
        try:
            future = self._start(host)
        except ApiError:
            self._uncount(uid)  # 没排上队，这一次不算他的
            raise
        if not wait([future], timeout=self.limits.budget).done:
            raise ApiError(504, "timeout")  # 检测还在后台继续；测完会进缓存，过一会儿再问就能直接拿到
        error = future.exception()
        if isinstance(error, guard.Refused):
            raise ApiError(*{"address": (422, "not_public"), "port": (422, "port")}.get(error.reason, (400, "bad_host")))
        if error is not None:  # 细节已经在 _run 里记进日志了
            raise ApiError(500, "internal")
        result = future.result()
        note["r"] = _brief(result)
        return {"ok": True, "result": result, "cached": False}

    def _who(self, token: str) -> str:
        """这个令牌是谁的。不是有效的登录、或者不在内测名单里，抛 ApiError。"""
        claims = token_claims(token)
        if claims is None or claims["exp"] <= self._now():
            raise ApiError(401, "unauthorized")
        key = hashlib.sha256(token.encode("ascii")).hexdigest()
        with self._lock:
            known = self._known.get(key)
            if known is not None and known[0] <= self._clock():
                del self._known[key]
                known = None
            if known is None:
                self._spend(self._asked, self.limits.auth_per_minute, 60.0, ApiError(503, "busy", 10))
        if known is None:
            status, body = self._post(
                self.supabase_url + "/rest/v1/rpc/is_invited",
                {"apikey": self.supabase_key, "Authorization": "Bearer " + token, "Content-Type": "application/json"},
                b"{}", 8.0,
            )
            if status in (401, 403):  # 数据库不认这个令牌
                raise ApiError(401, "unauthorized")
            try:
                invited = json.loads(body)
            except ValueError:
                invited = None
            if status != 200 or not isinstance(invited, bool):
                raise ApiError(502, "auth_unavailable")
            # 数据库验过签名了，令牌里写的用户编号可以信
            remember = min(self.limits.auth_ttl, claims["exp"] - self._now())
            known = (self._clock() + remember, claims["sub"], invited)
            with self._lock:
                self._known[key] = known
                while len(self._known) > 1000:
                    self._known.popitem(last=False)
        if not known[2]:
            raise ApiError(403, "not_invited")
        return known[1]

    def _cached(self, host: str) -> tuple[int, dict] | None:
        with self._lock:
            entry = self._cache.get(host)
            if entry is None:
                return None
            done, ttl, result = entry
            age = self._clock() - done
            if age >= ttl:
                del self._cache[host]
                return None
            return int(age), result

    def _count(self, uid: str) -> None:
        """给这个人记一次检测；超过限速就抛 ApiError，并告诉他多久以后再来。"""
        with self._lock:
            times = self._hits.setdefault(uid, deque())
            now = self._clock()
            while times and now - times[0] >= 86400.0:
                times.popleft()
            recent = [t for t in times if now - t < 60.0]
            if len(recent) >= self.limits.per_minute:
                raise ApiError(429, "rate_limited", math.ceil(60.0 - (now - recent[0])))
            if len(times) >= self.limits.per_day:
                raise ApiError(429, "rate_limited", math.ceil(86400.0 - (now - times[0])))
            times.append(now)
            for other in [u for u, t in self._hits.items() if now - t[-1] >= 86400.0]:  # 顺手清掉一天没来过的人
                del self._hits[other]

    def _uncount(self, uid: str) -> None:
        with self._lock:
            times = self._hits.get(uid)
            if times:
                times.pop()

    def _spend(self, times: deque, limit: int, window: float, error: ApiError) -> None:
        """窗口计数：window 秒内最多 limit 次。调用时要拿着锁。"""
        now = self._clock()
        while times and now - times[0] >= window:
            times.popleft()
        if len(times) >= limit:
            raise error
        times.append(now)

    def _start(self, host: str) -> Future:
        """开始检测 host，返回它的结果。这个网站正在测的话，就等同一次，不重复测。"""
        with self._lock:
            future = self._running.get(host)
            if future is not None:
                return future
            if len(self._running) >= self.limits.workers + self.limits.waiting:
                raise ApiError(503, "busy", 10)
            future = self._running[host] = self._pool.submit(self._run, host)
        return future

    def _run(self, host: str) -> dict:
        try:
            result = public_result(self._check(host))
            with self._lock:
                ttl = self.limits.failed_ttl if result["s"] == 3 else self.limits.cache_ttl
                self._cache[host] = (self._clock(), ttl, result)
                self._cache.move_to_end(host)
                while len(self._cache) > self.limits.cache_size:
                    self._cache.popitem(last=False)
            return result
        except guard.Refused:
            raise
        except Exception:
            log.exception("检测 %s 时出错", host)
            raise
        finally:
            with self._lock:
                self._running.pop(host, None)

    def close(self) -> None:
        """不再接新的检测，排着队还没开始的作废。正在测的那几个会跑完。"""
        self._pool.shutdown(wait=False, cancel_futures=True)


_REASONS = {
    200: "OK", 204: "No Content", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 413: "Content Too Large", 422: "Unprocessable Content", 429: "Too Many Requests",
    500: "Internal Server Error", 502: "Bad Gateway", 503: "Service Unavailable", 504: "Gateway Timeout",
}


def _bearer(environ) -> str:
    scheme, _, token = environ.get("HTTP_AUTHORIZATION", "").partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        raise ApiError(401, "unauthorized")
    return token


def _json_body(environ) -> dict:
    """读请求体，必须是一个不大的 JSON 对象。"""
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        raise ApiError(400, "bad_request") from None
    if length <= 0:
        raise ApiError(400, "bad_request")
    if length > MAX_BODY:
        raise ApiError(413, "too_large")
    try:
        data = json.loads(environ["wsgi.input"].read(length))
    except (ValueError, UnicodeDecodeError):
        raise ApiError(400, "bad_request") from None
    if not isinstance(data, dict):
        raise ApiError(400, "bad_request")
    return data


def _brief(result: dict) -> str:
    """日志里的一个词：等级，或者没测成。"""
    return result.get("g") or "-"


# ---------- 启动 ----------

def from_env(environ=os.environ) -> Service:
    """按环境变量把服务建好；启动时就检查 OpenSSL，版本不够或不认识后量子组直接报错，不带病上岗。

    SUPABASE_URL、SUPABASE_KEY：Supabase 项目地址和 publishable key。不给就读 site.config.json（镜像里带着一份），
                               文件位置可以用 PQ_CONFIG 换。
    PQ_ORIGINS：允许调用的网页来源，逗号隔开。不给就是项目的公开网页。
    """
    url, key = environ.get("SUPABASE_URL"), environ.get("SUPABASE_KEY")
    if not (url and key):
        config = site.read_config(environ.get("PQ_CONFIG") or site.CONFIG_FILE)
        url, key = config["url"], config["key"]
    origins = [o.strip().rstrip("/") for o in (environ.get("PQ_ORIGINS") or site.SITE_ORIGIN).split(",") if o.strip()]
    probe.pq_groups()
    version = subprocess.run([probe.find_openssl(), "version"], capture_output=True, text=True).stdout.strip()
    return Service(url, key, origins, openssl=" ".join(version.split()[:2]))


def serve(port: int = 8080, origins=None) -> None:
    """在本机启动服务，试用和排查用（python -m pqready serve）。只听 127.0.0.1，别的机器连不进来。"""
    from socketserver import ThreadingMixIn
    from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

    class Server(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    class Quiet(WSGIRequestHandler):
        def log_message(self, *args):  # 服务自己会记一行
            pass

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    environ = dict(os.environ)
    if origins:
        environ["PQ_ORIGINS"] = ",".join(origins)
    app = from_env(environ)
    with make_server("127.0.0.1", port, app, server_class=Server, handler_class=Quiet) as server:
        print(f"检测服务启动了：http://127.0.0.1:{port}/healthz （{app.openssl}，按 Ctrl+C 停止）", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
