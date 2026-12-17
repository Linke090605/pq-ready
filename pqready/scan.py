"""批量扫描：逐个域名做检测，限速、失败记录原因，最后写成 CSV。"""

from __future__ import annotations

import csv
import os
import re
import shutil
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import cert, probe, score, web

COLUMNS = [
    "host", "category", "scanned_host", "ip", "ip_skipped", "redirect", "http_status", "cdn", "cname", "server", "via",
    "tls13", "tls_version", "pq_kex", "pq_group", "default_group", "sig_alg", "pq_hello",
    "key_type", "key_bits", "curve", "cert_lifetime_days", "days_left", "issuer", "chain",
    "score", "grade", "tls13_how", "pq_how", "error", "scanned_at",
]
MIN_DELAY = 1.0  # 两个域名之间至少间隔 1 秒
RETRY_WAIT = 3.0  # 连不上时等几秒再试一次
_TARGET = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:\d{1,5})?")


def _read(path: str) -> list[tuple[str, str]]:
    """读清单，返回 [(域名, 分类)]，去重并保持原来的顺序。"""
    items: dict[str, str] = {}
    category = ""
    with open(path, encoding="utf-8-sig") as f:  # -sig：文件开头有 BOM 也能读
        for n, line in enumerate(f, 1):
            text = line.split("#", 1)[0].strip()
            if not text:
                continue
            if text.startswith("[") and text.endswith("]"):  # [分类]：管到下一个 [分类] 为止
                category = text[1:-1].strip()
                continue
            text = text.lower()
            if "://" in text:
                text = urlsplit(text).netloc
            text = text.split("/", 1)[0]
            if not _TARGET.fullmatch(text):
                raise ValueError(f"{path} 第 {n} 行不是域名：{line.strip()!r}")
            items.setdefault(text, category)
    return list(items.items())


def read_targets(path: str) -> list[str]:
    """读域名列表：去掉空行、# 注释和 [分类] 行，去重并保持原来的顺序。

    一行一个域名，可以带端口（localhost:8443）；贴进来的是网址就只取域名部分。
    """
    return [target for target, _ in _read(path)]


def scan_one(host: str, port: int = 443, guard=None, retry: bool = True) -> dict:
    """检测一个域名，返回一行结果（dict，键是 COLUMNS；category 由 scan_file 填）。

    guard 和 retry 是给检测服务用的：guard 是每次连接前的安全检查（见 guard.py），给了它，
    握手就只连它核对过的地址；retry=False 是连不上时不再等几秒重试（有人在等结果）。

    先像浏览器一样访问一次，找到访问者最后落在的主机（scanned_host），后面测的都是它。
    一个域名常有好几个地址：访问首页时握上手的是哪个（ip），后面的握手就都连哪个，测的始终是同一台服务器。
    - 连不上：只填 host 和 error，不打分
    - 能确定服务器不支持：算“不支持”，不算出错。能确定的情况有：
        服务器回了 TLS alert；访问首页时 TLS 1.3 也在候选里，服务器却选了旧版本；
        默认握手通、只换成后量子组就不通（对方关连接，或者重置、不回应并且对照握手仍然通）
    - 没测成（说不清是不支持还是网络问题）：那一项按不支持算，原因写进 error
    - OpenSSL 的握手没成功，但访问首页时协商出的就是 TLS 1.3：按支持算，也写进 error
    - 带后量子密钥的 ClientHello 得不到回应、只带传统组的才有回应：pq_hello 记 stalled
    """
    row = dict.fromkeys(COLUMNS, "")
    row["host"] = host if port == 443 else f"{host}:{port}"
    row["scanned_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    errors: list[str] = []

    # 1. 访问首页：找到主站，顺便拿到证书链、协议版本和响应头
    checked = {"guard": guard} if guard is not None else {}
    v = web.visit(host, port, **checked)
    if v.unreachable and retry:  # 域名解析失败、连接超时可能只是一时的（实测 www.berkeley.edu 出现过）：等几秒再试一次
        time.sleep(RETRY_WAIT)
        v = web.visit(host, port, **checked)
    row["redirect"] = v.redirect
    if v.unreachable:
        row["error"] = f"连不上：{v.error}"
        return row
    name, _, number = v.host.partition(":")
    port = int(number or 443)
    row["scanned_host"] = v.host
    row["ip"] = v.address
    row["ip_skipped"] = " ".join(v.skipped)  # 排在前面、握手没回应而被跳过的地址
    if guard is not None and not v.address:
        # 没有地址的话 OpenSSL 会自己去解析域名，那就绕过安全检查了
        raise RuntimeError("访问首页没有留下连的是哪个地址，握手没法只连核对过的地址")
    at = {"address": v.address} if v.address else {}  # 后面的握手都连同一个地址
    row["http_status"] = v.status  # 0：TLS 连上了，但没等到 HTTP 回应
    row["cdn"] = web.detect_cdn(v.headers, v.cname)
    # 认 CDN 的依据也记下来：DNS 别名最终指向的名字（没有别名就空着）、Server 和 Via 响应头
    row["cname"] = v.cname if v.cname != name else ""
    row["server"] = v.headers.get("server", "")[:60]
    row["via"] = v.headers.get("via", "")[:80]
    row["tls_version"] = v.tls_version
    info = None
    if v.chain:
        try:
            info = cert.parse_der(v.chain[0])
            row["chain"] = cert.chain_keys(v.chain)
        except Exception as e:  # 证书解析不了
            errors.append(f"证书：{type(e).__name__}: {e}")
    else:
        errors.append(f"证书：{v.error}")

    # 2. TLS 1.3：先用默认的 ClientHello（带后量子和传统两种 key share，和新版浏览器一样）
    tls13 = probe.supports_tls13(name, port, **at)
    default_group = tls13.group
    stalled = False
    if not tls13.ok and tls13.failure != "alert":
        # 没等到明确的答复。换成只带传统组的小 ClientHello 再试
        classic = probe.supports_tls13_classic(name, port, **at)
        answered = classic.ok or classic.failure == "alert"
        # 带后量子密钥的大 ClientHello 没人理，小的却有答复（第 1 步访问首页时也是这样），问题就出在后量子那部分
        big_hello_worked = bool(v.tls_version) and not v.small_hello
        stalled = tls13.failure in ("timeout", "reset", "closed") and (answered or v.small_hello) and not big_hello_worked
        if answered:
            tls13 = classic
    # 第 1 步访问首页时 Python 自己也握了一次手，那次 TLS 1.3 也在候选里
    seen_tls13 = v.tls_version == "TLSv1.3"  # 协商出了 1.3：服务器支持
    chose_older = v.tls_version in ("TLSv1", "TLSv1.1", "TLSv1.2")  # 服务器选了旧版本：它不支持 1.3
    has_tls13 = tls13.ok or seen_tls13
    if seen_tls13 and not tls13.ok:
        errors.append(f"OpenSSL 的握手没成功（{tls13.detail}），但访问首页时用的就是 TLS 1.3，按支持算")

    # 3. 后量子：只给后量子混合组
    pq = None
    refused = False  # 没有回 alert，但能确定是不支持
    if has_tls13:
        pq = probe.supports_pq_kex(name, port, **at)
        if not pq.ok and pq.failure in ("timeout", "reset", "other"):
            pq = probe.supports_pq_kex(name, port, **at)  # 可能只是网络抖动：再试一次
        if not pq.ok and pq.failure != "alert":
            if stalled:
                refused = True  # 这台服务器本来就处理不了带后量子密钥的 ClientHello
            elif tls13.ok and pq.failure == "closed":
                refused = True  # 刚握手成功，只换了密钥交换组，对方就关连接
            elif tls13.ok and pq.failure in ("timeout", "reset"):
                # 对照：默认握手现在还通，说明不是网络问题，是对方不接受只有后量子组的握手
                refused = probe.supports_tls13(name, port, **at).ok

    tls13_clear = has_tls13 or tls13.failure == "alert" or chose_older
    pq_clear = pq is None or pq.ok or pq.failure == "alert" or refused
    if not tls13_clear:
        errors.append(f"TLS 1.3 握手：{tls13.detail}")
    if not pq_clear:
        errors.append(f"后量子握手：{pq.detail}")

    row["error"] = "；".join(errors)
    if info is None and not tls13_clear:
        return row  # 证书和握手都没测成：不打分

    # 4. 填表、打分
    row["tls13"] = has_tls13
    row["tls13_how"] = tls13.how  # OpenSSL 那次握手的结果；和 tls13 对不上时看 error
    row["default_group"] = default_group
    row["sig_alg"] = tls13.sig
    row["pq_hello"] = "stalled" if stalled else ""
    row["pq_kex"] = bool(pq and pq.ok)
    row["pq_how"] = pq.how if pq else ""
    row["pq_group"] = pq.group if pq else ""
    if info:
        row["key_type"] = info.key_type
        row["key_bits"] = info.key_bits
        row["curve"] = info.curve or ""
        row["cert_lifetime_days"] = info.lifetime_days
        row["days_left"] = (info.not_after - datetime.now(timezone.utc)).days
        row["issuer"] = info.issuer
    result = score.SiteResult(
        tls13=row["tls13"],
        pq_kex=row["pq_kex"],
        cert_lifetime_days=info.lifetime_days if info else None,
        key_type=info.key_type if info else None,
        key_bits=info.key_bits if info else None,
    )
    row["score"] = score.score(result)
    row["grade"] = score.grade(row["score"])
    return row


def _summary(row: dict) -> str:
    """一行进度：实际测的主机（和清单里写的不一样时）、四项结果和总分。"""
    where = f"→ {row['scanned_host']}  " if row["scanned_host"] not in ("", row["host"]) else ""
    if row["score"] == "":
        return f"{where}没测成：{row['error']}"
    mark = {True: "✓", False: "✗"}
    cert_part = f"证书 {row['cert_lifetime_days']} 天  {row['key_type']} {row['key_bits']}" if row["key_type"] else "证书 ?"
    text = f"{where}TLS 1.3 {mark[row['tls13']]}  后量子 {mark[row['pq_kex']]}  {cert_part}  → {row['score']} {row['grade']}"
    notes = [row["error"]] if row["error"] else []
    if row["pq_hello"]:
        notes.append("带后量子密钥的 ClientHello 得不到回应")
    if row["ip_skipped"]:
        notes.append(f"跳过了 {len(row['ip_skipped'].split())} 个握手没回应的地址")
    return f"{text}  （{'；'.join(notes)}）" if notes else text


def scan_file(targets_path: str, output_csv: str, delay: float = 1.0, history: str | None = None) -> None:
    """扫描整个列表并写 CSV。两个域名之间至少间隔 1 秒，扫完一个写一行。

    给了 history 目录，扫完后在里面留一份按开始扫描那天（UTC）命名的副本，同一天再扫会覆盖。
    """
    started = datetime.now(timezone.utc)
    targets = _read(targets_path)
    probe.pq_groups()  # 一开始就检查 OpenSSL：版本不够或不认识后量子组直接报错，免得整批都被误判
    delay = max(delay, MIN_DELAY)

    failed = 0
    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        for i, (target, category) in enumerate(targets, 1):
            if i > 1:
                time.sleep(delay)
            host, _, port = target.partition(":")
            try:
                row = scan_one(host, int(port or 443))
            except Exception as e:  # 意料之外的错误也不能让整批停下
                row = dict.fromkeys(COLUMNS, "")
                row.update(host=target, error=f"内部错误：{type(e).__name__}: {e}")
            row["category"] = category
            writer.writerow(row)
            f.flush()  # 中途按 Ctrl+C，已经扫完的也都在文件里
            if row["score"] == "":
                failed += 1
            print(f"[{i:>{len(str(len(targets)))}}/{len(targets)}] {target:<24} {_summary(row)}", flush=True)

    print(f"扫完 {len(targets)} 个，{failed} 个没测成，结果在 {output_csv}")
    if history:
        os.makedirs(history, exist_ok=True)
        copy = os.path.join(history, f"{started:%Y-%m-%d}.csv")
        shutil.copyfile(output_csv, copy)
        print(f"历史副本：{copy}")
