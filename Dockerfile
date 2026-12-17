FROM python:3.12-slim

ARG TARGETARCH=amd64

RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${TARGETARCH}" \
       -o /usr/local/bin/cloudflared \
    && chmod +x /usr/local/bin/cloudflared \
    && cloudflared --version

WORKDIR /app
COPY app.py /app/app.py

RUN useradd -m -u 10001 appuser && mkdir -p /data /home/appuser/.cloudflared && chown -R appuser:appuser /app /data /home/appuser/.cloudflared && chmod 0700 /home/appuser/.cloudflared
USER appuser

EXPOSE 8088
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8088/healthz', timeout=3)"

CMD ["python3", "-u", "/app/app.py"]
