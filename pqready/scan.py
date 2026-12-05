"""批量扫描：逐个域名做检测，限速、超时、失败记录原因，最后写成 CSV。"""

from __future__ import annotations

import time  # noqa: F401  两个域名之间 time.sleep(delay)


def read_targets(path: str) -> list[str]:
    """读域名列表：去掉空行和 # 开头的注释，去重并保持原来的顺序。

    TODO（第 3 周）
    """
    raise NotImplementedError


def scan_one(host: str) -> dict:
    """检测一个域名，返回一行结果（dict）。

    建议的列：host, tls13, pq_kex, key_type, key_bits, curve, cert_lifetime_days,
    days_left, issuer, score, grade, error

    TODO（第 3 周）：
    1. 调 probe.supports_tls13 / probe.supports_pq_kex
    2. 调 cert.fetch_cert_pem + cert.parse_cert
    3. 组装 score.SiteResult，算出 score 和 grade
    4. 任何一步出错都不要让整批停下：把异常信息写进 error 列
    """
    raise NotImplementedError


def scan_file(targets_path: str, output_csv: str, delay: float = 1.0) -> None:
    """扫描整个列表并写 CSV。两个域名之间至少间隔 1 秒。

    TODO（第 3 周）：可以用 pandas.DataFrame(rows).to_csv(output_csv, index=False)
    """
    raise NotImplementedError
