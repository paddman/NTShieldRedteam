FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid 10001 ntshield \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin ntshield

WORKDIR /app
COPY pyproject.toml README.md ./
COPY ntshield_redteam ./ntshield_redteam
RUN pip install . \
    && mkdir -p /data/scans /tmp/ntshield-redteam \
    && chown -R ntshield:ntshield /data /tmp/ntshield-redteam

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=4s --start-period=20s --retries=3 \
  CMD python -c "import json,urllib.request; json.load(urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3))" || exit 1

CMD ["uvicorn", "ntshield_redteam.main:app", "--host", "0.0.0.0", "--port", "8080", "--workers", "1", "--proxy-headers"]
