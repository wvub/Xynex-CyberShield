FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml ./
COPY cybershield ./cybershield
RUN pip install --no-cache-dir . && useradd -m shield && mkdir /data
COPY docker-entrypoint.sh /usr/local/bin/
ENV XYNEX_DB=/data/cybershield.db XYNEX_HOST=0.0.0.0 PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 8000
ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["cybershield"]
