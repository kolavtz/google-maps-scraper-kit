# Gateway: Supabase Auth in front of the Google Maps Scraper engine.
# FastAPI service that verifies Supabase JWTs (JWKS) and proxies /api/* to the engine.
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
    # Required for PyJWT with crypto (cryptography backend)
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /kit
COPY gateway/ gateway/

# Install Python dependencies from requirements.txt
RUN pip install --no-cache-dir -r gateway/requirements.txt

# Environment: Supabase credentials and engine config are injected via docker-compose env
ENV PYTHONUNBUFFERED=1

# Expose the gateway port (default 8090)
EXPOSE 8090

# Run the gateway service
CMD ["uvicorn", "gateway.serve:app", "--host", "0.0.0.0", "--port", "8090"]