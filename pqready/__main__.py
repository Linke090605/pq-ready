"""命令行入口：python -m pqready scan ... / report ... / site ... / doctor / serve"""

import argparse
import sys


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="pqready", description="网站后量子就绪检测器")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="扫描域名列表，输出 CSV")
    p_scan.add_argument("targets", help="域名列表文件，一行一个")
    p_scan.add_argument("-o", "--output", default="results.csv", help="结果 CSV 路径")
    p_scan.add_argument("--delay", type=float, default=1.0, help="两个域名之间间隔的秒数，最少 1 秒")
    p_scan.add_argument("--history", metavar="目录", help="扫完后在这个目录里留一份按日期命名的副本（2026-12-11.csv），画趋势用")

    p_report = sub.add_parser("report", help="根据 CSV 生成报告")
    p_report.add_argument("results", help="scan 输出的 CSV")
    p_report.add_argument("-o", "--outdir", default="reports", help="报告输出目录")
    p_report.add_argument("--lang", choices=["zh", "en"], default="zh", help="报告的语言：zh 中文（默认），en 英文")
    p_report.add_argument("--history", metavar="目录", help="历史结果所在的目录：报告里加上趋势")

    p_site = sub.add_parser("site", help="生成公开网页（一个 index.html）")
    p_site.add_argument("results", nargs="?", help="scan 输出的 CSV；不给就用历史目录里最新的一份")
    p_site.add_argument("-o", "--outdir", default="_site", help="网页输出目录")
    p_site.add_argument("--history", metavar="目录", help="历史结果所在的目录：网页里加上趋势和变化")
    p_site.add_argument("--config", metavar="文件", help="监控服务的配置；不给就用当前目录下的 site.config.json（有的话）")

    p_doctor = sub.add_parser("doctor", help="自检：OpenSSL 版本、认识哪些后量子组，并试测一个网站")
    p_doctor.add_argument("host", nargs="?", default="www.cloudflare.com", help="试测的网站，默认 www.cloudflare.com")
    p_doctor.add_argument("-o", "--output", default="doctor.txt", help="原始输出存到哪个文件")

    p_serve = sub.add_parser("serve", help="在本机启动检测服务，试用和排查用（正式运行见 Dockerfile）")
    p_serve.add_argument("--port", type=int, default=8080, help="端口，默认 8080")
    p_serve.add_argument("--origin", action="append", metavar="网址", help="允许哪个网页来源调用，可以给多次；不给就是项目的公开网页")

    args = parser.parse_args(argv)

    if args.command == "scan":
        from .scan import scan_file

        scan_file(args.targets, args.output, delay=max(args.delay, 1.0), history=args.history)
    elif args.command == "report":
        from .report import make_report

        make_report(args.results, args.outdir, lang=args.lang, history=args.history)
    elif args.command == "site":
        import os

        from .site import CONFIG_FILE, build

        config = args.config or (CONFIG_FILE if os.path.exists(CONFIG_FILE) else None)
        return build(args.results, args.outdir, history=args.history, config=config)
    elif args.command == "doctor":
        from .doctor import run

        run(args.host, args.output)
    elif args.command == "serve":
        from .service import serve

        serve(args.port, args.origin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
