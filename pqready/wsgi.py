"""正式运行时的入口：gunicorn pqready.wsgi:app（运行方式见仓库根目录的 gunicorn.conf.py 和 Dockerfile）。

一加载就按环境变量把服务建好，并检查 OpenSSL。配置不对或者 OpenSSL 不合格，进程起不来，
部署平台就不会把请求交给它。
"""

import logging

from .service import from_env

logging.basicConfig(level=logging.INFO, format="%(message)s")  # 服务自己写的日志每行已经是一条 JSON
app = from_env()
