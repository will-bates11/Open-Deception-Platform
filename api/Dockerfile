FROM python:3.11-slim

WORKDIR /app

# Install curl for healthcheck support
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Install API dependencies from a requirements file aligned with root constraints.
COPY api/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Copy the full repository so API imports of ../core and ../honeypots resolve.
COPY . /app

WORKDIR /app/api
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --retries=3 --start-period=15s \
    CMD curl -f http://localhost:5000/health || exit 1

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "5000"]
