FROM python:3.11-slim
WORKDIR /app
COPY app.py .
RUN pip install twisted
EXPOSE 3306
CMD ["python", "app.py"]
