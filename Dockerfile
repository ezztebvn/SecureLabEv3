FROM python:3.11-slim-bookworm

WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py ./
COPY templates ./templates

# [FIX #8] No ejecutar como root: se crea un usuario sin privilegios.
RUN useradd --create-home appuser && mkdir -p /data && chown -R appuser /data
USER appuser

ENV PYTHONUNBUFFERED=1 DATABASE_PATH=/data/securedev.db
EXPOSE 8000

# [FIX #8] Servidor WSGI de producción (gunicorn) en lugar del servidor de
# desarrollo de Flask. 1 worker para mantener coherentes las métricas Prometheus.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--threads", "4", "app:create_app()"]
