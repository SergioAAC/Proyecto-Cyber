FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends nmap && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -r requirements.txt gunicorn
ENV PORT=8080 SEGURIFERCH_TCP_CONNECT=1
# 1 worker: los escaneos viven en memoria del proceso
CMD gunicorn -b 0.0.0.0:$PORT -w 1 --threads 8 --timeout 0 app:app
