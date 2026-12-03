FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src \
    GATEWAY_ENV=production

WORKDIR /app

# Non-root runtime user for least-privilege container execution
RUN groupadd -r appuser && useradd -r -g appuser appuser

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /app/requirements.txt

COPY src /app/src
RUN chown -R appuser:appuser /app
USER appuser

EXPOSE 8080

# Cloud Run routes container traffic via $PORT on the container network interface;
# local tests bind strictly to 127.0.0.1 (see main.py).
CMD ["sh", "-c", "exec uvicorn armor_gateway.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1"]
