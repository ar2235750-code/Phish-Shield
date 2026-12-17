FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PHISHGUARD_HOST=0.0.0.0 PHISHGUARD_DB_PATH=/data/phishguard.db
WORKDIR /app

COPY requirements.txt .
# Install app dependencies + gunicorn (server; not in requirements.txt so
# Vercel deployments stay under the 50 MB lambda size limit).
RUN pip install --no-cache-dir -r requirements.txt gunicorn>=22.0

COPY src ./src
COPY web ./web
COPY data ./data

# Run as an unprivileged user; /data is the only writable location.
RUN useradd --system --uid 10001 --no-create-home phish && mkdir /data && chown phish /data
USER phish
VOLUME ["/data"]
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=2).status == 200 else 1)"

# One worker + threads: the rate limiter is in-process memory.
CMD ["gunicorn", "--chdir", "src", "--bind", "0.0.0.0:5000", "--workers", "1", "--threads", "4", "phishguard.app:create_app()"]
