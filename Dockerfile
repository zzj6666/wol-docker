FROM python:3.12-alpine

WORKDIR /app
COPY app.py index.html ./

ENV PORT=8080 \
    DATA_FILE=/data/devices.json \
    WOL_BROADCAST=255.255.255.255 \
    WOL_PORT=9

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

CMD ["python", "-u", "app.py"]
