FROM python:3.11-slim
WORKDIR /app
COPY app.py .
RUN pip install twisted
EXPOSE 5353/udp
CMD ["python", "app.py"]
