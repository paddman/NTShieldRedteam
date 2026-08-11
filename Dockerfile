FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid 10001 ntshield \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin ntshield \
    && mkdir -p /var/lib/ntshield-redteam \
    && chown -R 10001:10001 /var/lib/ntshield-redteam

WORKDIR /app
COPY pyproject.toml README.md ./
COPY ntshield_redteam ./ntshield_redteam
RUN pip install --no-cache-dir .

USER 10001:10001
EXPOSE 8080

CMD ["uvicorn", "ntshield_redteam.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-server-header"]
