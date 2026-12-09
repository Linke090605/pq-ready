"""批量扫描：逐个域名做检测，限速、失败记录原因，最后写成 CSV。"""

from __future__ import annotations

import csv
import re
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import cert, probe, score, web

COLUMNS = [
    "host", "category", "scanned_host", "redirect", "cdn", "cname", "server", "via",
    "tls13", "tls_version", "pq_kex", "pq_group", "default_group", "sig_alg",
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


def scan_one(host: str, port: int = 443) -> dict:
    """检测一个域名，返回一行结果（dict，键是 COLUMNS；category 由 scan_file 填）。

    先像浏览器一样访问一次，找到访问者最后落在的主机（scanned_host），后面测的都是它。
    - 连不上：只填 host 和 error，不打分
    - 服务器明确回绝握手：算“不支持”，不算出错
    - 握手超时、连接被重置等没测成的情况：那一项按不支持算，原因写进 error
    - OpenSSL 的握手没成功，但访问首页时协商出的就是 TLS 1.3：按支持算，也写进 error
    """
    row = dict.fromkeys(COLUMNS, "")
    row["host"] = host if port == 443 else f"{host}:{port}"
    row["scanned_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    errors: list[str] = []

    # 1. 访问首页：找到主站，顺便拿到证书链、协议版本和响应头
    v = web.visit(host, port)
    if v.unreachable:  # 域名解析失败、连接超时可能只是一时的（实测 www.berkeley.edu 出现过）：等几秒再试一次
        time.sleep(RETRY_WAIT)
        v = web.visit(host, port)
    row["redirect"] = v.redirect
    if v.unreachable:
        row["error"] = f"连不上：{v.error}"
        return row
    name, _, number = v.host.partition(":")
    port = int(number or 443)
    row["scanned_host"] = v.host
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
    tls13 = probe.supports_tls13(name, port)
    default_group = tls13.group
    if not tls13.ok and tls13.failure != "alert":
        # 没测成。换成只带传统组的小 ClientHello 再试，排除“服务器处理不了带后量子的大 ClientHello”
        classic = probe.supports_tls13_classic(name, port)
        if classic.ok:
            errors.append(f"默认握手失败（{tls13.detail}），只给传统密钥交换组才成功")
        if classic.ok or classic.failure == "alert":
            tls13 = classic
    # 第 1 步访问首页时 Python 自己也握了一次手：它协商出 TLS 1.3，就说明服务器支持
    seen_tls13 = v.tls_version == "TLSv1.3"
    has_tls13 = tls13.ok or seen_tls13
    if seen_tls13 and not tls13.ok:
        errors.append(f"OpenSSL 的握手没成功（{tls13.detail}），但访问首页时用的就是 TLS 1.3，按支持算")

    # 3. 后量子：只给后量子混合组。没测成（超时、连接被重置）可能只是网络抖动，再试一次
    pq = None
    if has_tls13:
        pq = probe.supports_pq_kex(name, port)
        if not pq.ok and pq.failure in ("timeout", "other"):
            pq = probe.supports_pq_kex(name, port)

    # 什么算“明确不支持”：服务器回了 TLS alert。
    # 后量子那次还多一种：OpenSSL 刚用 TLS 1.3 握手成功，只换了密钥交换组，服务器就直接关连接。
    tls13_clear = has_tls13 or tls13.failure == "alert"
    pq_clear = pq is None or pq.ok or pq.failure == "alert" or (pq.failure == "closed" and tls13.ok)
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
    return f"{text}  （{row['error']}）" if row["error"] else text


def scan_file(targets_path: str, output_csv: str, delay: float = 1.0) -> None:
    """扫描整个列表并写 CSV。两个域名之间至少间隔 1 秒，扫完一个写一行。"""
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
