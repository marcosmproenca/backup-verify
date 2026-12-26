FROM python:3.12-slim

WORKDIR /app
COPY backup_verify.py /app/backup_verify.py

ENTRYPOINT ["python", "/app/backup_verify.py"]
