"""命令行入口：python -m pqready scan ... / python -m pqready report ..."""

import argparse
import sys


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="pqready", description="网站后量子就绪检测器")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="扫描域名列表，输出 CSV")
    p_scan.add_argument("targets", help="域名列表文件，一行一个")
    p_scan.add_argument("-o", "--output", default="results.csv", help="结果 CSV 路径")
    p_scan.add_argument("--delay", type=float, default=1.0, help="两个域名之间间隔的秒数，最少 1 秒")

    p_report = sub.add_parser("report", help="根据 CSV 生成报告")
    p_report.add_argument("results", help="scan 输出的 CSV")
    p_report.add_argument("-o", "--outdir", default="reports", help="报告输出目录")

    args = parser.parse_args(argv)

    if args.command == "scan":
        from .scan import scan_file

        scan_file(args.targets, args.output, delay=max(args.delay, 1.0))
    elif args.command == "report":
        from .report import make_report

        make_report(args.results, args.outdir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
