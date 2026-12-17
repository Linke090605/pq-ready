"""检测服务在容器里怎么跑。gunicorn 启动时会自动读当前目录下的这个文件。"""

import os

bind = "0.0.0.0:" + os.environ.get("PORT", "8080")
workers = 1  # 限速和缓存都记在内存里，所以只开一个进程
worker_class = "gthread"
threads = 12  # 同时处理几个请求。同时检测几个网站另有上限，见 pqready/service.py 的 Limits
timeout = 120  # 工作进程这么久没动静就重启它
graceful_timeout = 20
keepalive = 75  # 前面有一层反向代理：连接留久一点，免得代理复用到刚被这边关掉的连接
accesslog = None  # 每次请求的日志由服务自己写，一行一条 JSON
errorlog = "-"
control_socket_disable = True  # 不开 gunicorn 的管理接口：用不着，容器里的用户也没有能放它的主目录
