FROM python:3.11-slim
WORKDIR /app
COPY app.py .
RUN pip install paramiko
EXPOSE 2222
CMD ["python", "app.py"]
