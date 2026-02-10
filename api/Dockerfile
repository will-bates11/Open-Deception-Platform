FROM python:3.11-slim

WORKDIR /app

# Install API dependencies from a requirements file aligned with root constraints.
COPY api/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# Copy the full repository so API imports of ../core and ../honeypots resolve.
COPY . /app

WORKDIR /app/api
EXPOSE 5000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "5000"]
