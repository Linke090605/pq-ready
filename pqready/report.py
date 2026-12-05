"""报告：读 scan 输出的 CSV，画图并写一份 Markdown 报告。"""

from __future__ import annotations


def make_report(results_csv: str, outdir: str) -> None:
    """生成报告。

    TODO（第 4 周）建议包含：
    1. 等级分布柱状图（A/B/C/D 各多少个）
    2. 各项支持率：TLS 1.3、后量子密钥交换、≤ 100 天证书、强密钥
    3. CDN 站点和非 CDN 站点分开统计（按 issuer 判断）
    4. 几个典型案例：满分的、最低分的、扫描失败的
    5. 结尾写清楚：支持后量子密钥交换 ≠ 证书签名已经是后量子
    """
    raise NotImplementedError
