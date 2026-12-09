"""批量扫描：逐个域名做检测，限速、超时、失败记录原因，最后写成 CSV。"""

from __future__ import annotations

import csv
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from . import cert, probe, score

COLUMNS = [
    "host", "category", "tls13", "pq_kex", "key_type", "key_bits", "curve",
    "cert_lifetime_days", "days_left", "issuer", "score", "grade", "error", "scanned_at",
]
MIN_DELAY = 1.0  # 两个域名之间至少间隔 1 秒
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


def _why(e: OSError) -> str:
    """把连接异常翻译成一句原因。"""
    if isinstance(e, socket.gaierror):
        return "域名解析失败"
    if isinstance(e, TimeoutError):
        return "超时"
    if isinstance(e, ConnectionRefusedError):
        return "拒绝连接"
    if isinstance(e, ConnectionResetError):
        return "连接被重置"
    return e.strerror or str(e) or type(e).__name__


def scan_one(host: str, port: int = 443) -> dict:
    """检测一个域名，返回一行结果（dict，键是 COLUMNS；category 由 scan_file 填）。

    - 连不上：只填 host 和 error，不打分
    - 服务器明确回绝握手：算“不支持”，不算出错
    - 握手超时、连接被重置等没测成的情况：那一项按不支持算，原因写进 error
    """
    row = dict.fromkeys(COLUMNS, "")
    row["host"] = host if port == 443 else f"{host}:{port}"
    row["scanned_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    errors: list[str] = []

    # 1. 证书（顺便确认连得上）
    info = None
    try:
        info = cert.parse_cert(cert.fetch_cert_pem(host, port))
    except ssl.SSLError as e:  # 连上了，但 TLS 握手没成
        errors.append(f"证书：{getattr(e, 'reason', None) or e.strerror or e}")
    except OSError as e:  # 域名解析失败、拒绝连接、超时：后面不用测了
        row["error"] = f"连不上：{_why(e)}"
        return row
    except Exception as e:  # 证书解析不了
        errors.append(f"证书：{type(e).__name__}: {e}")

    # 2. 两次握手：先不限制密钥交换组，再只给后量子组
    tls13 = probe.supports_tls13(host, port)
    pq = probe.supports_pq_kex(host, port) if tls13.ok else None
    # 什么算“明确不支持”：服务器回了 TLS alert。
    # 后量子那次还多一种：TLS 1.3 刚握手成功，只换了密钥交换组，服务器就直接关连接。
    tls13_clear = tls13.ok or tls13.failure == "alert"
    pq_clear = pq is None or pq.ok or pq.failure in ("alert", "closed")
    if not tls13_clear:
        errors.append(f"TLS 1.3 握手：{tls13.detail}")
    if not pq_clear:
        errors.append(f"后量子握手：{pq.detail}")

    row["error"] = "；".join(errors)
    if info is None and not tls13_clear:
        return row  # 证书和握手都没测成：不打分

    # 3. 填表、打分
    row["tls13"] = tls13.ok
    row["pq_kex"] = bool(pq and pq.ok)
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
    """一行进度：四项结果和总分。"""
    if row["score"] == "":
        return f"没测成：{row['error']}"
    mark = {True: "✓", False: "✗"}
    cert_part = f"证书 {row['cert_lifetime_days']} 天  {row['key_type']} {row['key_bits']}" if row["key_type"] else "证书 ?"
    text = f"TLS 1.3 {mark[row['tls13']]}  后量子 {mark[row['pq_kex']]}  {cert_part}  → {row['score']} {row['grade']}"
    return f"{text}  （{row['error']}）" if row["error"] else text


def scan_file(targets_path: str, output_csv: str, delay: float = 1.0) -> None:
    """扫描整个列表并写 CSV。两个域名之间至少间隔 1 秒，扫完一个写一行。"""
    targets = _read(targets_path)
    probe.find_openssl()  # 一开始就检查 OpenSSL 版本，不合格直接报错，免得整批都被误判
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
