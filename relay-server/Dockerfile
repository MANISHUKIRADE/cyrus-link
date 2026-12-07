FROM python:3.12-slim

WORKDIR /app
RUN pip install --no-cache-dir cryptography

COPY laptop-daemon/laptop_daemon /app/laptop-daemon/laptop_daemon
COPY relay-server/relay_server.py /app/relay-server/relay_server.py

EXPOSE 8766
CMD ["python3", "/app/relay-server/relay_server.py", "--host", "0.0.0.0", "--port", "8766"]
