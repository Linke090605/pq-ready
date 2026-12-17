# 检测服务的容器镜像：Debian 13（自带 OpenSSL 3.5，认识后量子混合组）+ Python 3.14 + gunicorn。
# 镜像由 GitHub Actions 构建、试运行、推到 ghcr.io（见 .github/workflows/image.yml），部署在 Azure Container Apps。
# 在本机试用不用它：python -m pqready serve

FROM python:3.14-slim-trixie

# 握手检测调用的是 openssl 命令行
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# 要装的包连同每个文件的校验值都写死在 requirements-server.txt 里，下载到的文件对不上就装不上
COPY requirements-server.txt ./
RUN pip install --no-cache-dir --require-hashes -r requirements-server.txt

COPY pqready/ pqready/
COPY gunicorn.conf.py site.config.json ./

# 构建时就检查一遍：OpenSSL 版本够不够、认不认识 X25519MLKEM768。不合格的镜像造不出来
RUN python -c "from pqready import probe; print(probe.find_openssl(), probe.pq_groups())"

# 不用 root 身份运行
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin pq
USER 10001

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/tmp PORT=8080
EXPOSE 8080

# 配置在 gunicorn.conf.py（gunicorn 会自动读当前目录下的这个文件）
CMD ["gunicorn", "pqready.wsgi:app"]
