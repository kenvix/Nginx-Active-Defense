FROM python:3.13-slim
WORKDIR /opt/honeypot
RUN pip install --no-cache-dir maxminddb==3.3.0
COPY collectors.py server.py control.py app.js theme.js index.html style.css land.json ./
USER 65532:65532
ENTRYPOINT ["python3", "-B", "server.py"]
