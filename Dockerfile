# 3D Cyber Radar — safe synthetic demo image by default.
# RADAR_DEMO_MODE=1: simulated RFC 5737 traffic, neutral demo node, no host
# sockets read, no CTI/GeoIP fetches, process containment disabled, no secrets.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="3d-cyber-radar" \
      org.opencontainers.image.version="1.1.1" \
      org.opencontainers.image.source="https://github.com/shakeddadon6-ui/3d-cyber-radar"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    RADAR_DEMO_MODE=1 \
    HOME=/tmp

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
 && useradd --create-home --uid 10001 appuser
COPY server.py demo_data.py risk.py soc_export.py stix_export.py ./
COPY static/ ./static/
COPY VERSION CHANGELOG.md ./
USER appuser
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/telemetry', timeout=4)"
CMD ["uvicorn", "server:app", "--host", "0.0.0.0", "--port", "8000"]
