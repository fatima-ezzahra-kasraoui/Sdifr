FROM python:3.12-slim

WORKDIR /app

# Dépendances système minimales (certificats pour les appels HTTPS
# vers l'API PAN-OS et les flux de threat intel publics)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# snapshots/, logs/, models/ et threat_intel/ sont des données mutables :
# monter des volumes dessus en production pour persister entre redémarrages.
RUN mkdir -p snapshots logs

EXPOSE 8765

ENV SDIFR_LOG_DIR=/app/logs \
    SDIFR_FRONTEND_ORIGINS=http://localhost:5173

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/api/health')" || exit 1

CMD ["uvicorn", "api_server:app", "--host", "0.0.0.0", "--port", "8765"]
