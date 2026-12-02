FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip python3-venv \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt
COPY . .
ENV CLASSIFIER_URL=http://127.0.0.1:8601 TARGET_URL=http://127.0.0.1:8700
ENV INGEST_URL= INGEST_TOKEN= CONTROL_TOKEN= ALLOW_TEST_IP=1 CORS_ORIGIN=*
EXPOSE 8600
CMD ["bash", "start.sh"]
