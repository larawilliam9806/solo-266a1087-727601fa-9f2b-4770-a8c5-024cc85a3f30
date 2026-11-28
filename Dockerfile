FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PROC_ROOT=/proc \
    ENABLE_CHILD_REAPER=true \
    ENABLE_BACKGROUND_WATCHER=true \
    WATCH_INTERVAL_SECONDS=2 \
    DEMO_MOUNTPOINT=/var/log/demo \
    DEMO_LOG_PATH=/var/log/demo/shared-deleted.log \
    DEMO_SIZE_MB=64

WORKDIR /app

# procps gives operators ps/pkill; lsof is useful for independent verification
# of the /proc-based scan. The API itself does not shell out to either tool.
RUN apt-get update \
    && apt-get install -y --no-install-recommends lsof procps \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
RUN chmod +x /app/entrypoint.sh /app/demo_holder.py /app/setup_demo.py \
    && mkdir -p /var/log/demo

EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=12 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status == 200 else 1)"

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
