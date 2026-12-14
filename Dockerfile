FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_ENV=production \
    FLASK_DEBUG=false \
    TRUSTED_PROXY_HOPS=1 \
    SESSION_COOKIE_SECURE=true \
    HSTS_ENABLED=true \
    PORT=8000

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py backup_db.py restore_db.py DEPLOYMENT.md ./
COPY static/ ./static/
COPY templates/ ./templates/

RUN mkdir -p /app/backups && useradd -m appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 8000

CMD ["sh", "-c", "gunicorn --preload --bind 0.0.0.0:${PORT:-8000} --workers 2 --threads 4 --timeout 60 app:app"]
