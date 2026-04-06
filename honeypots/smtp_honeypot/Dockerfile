FROM python:3.11-slim
WORKDIR /app
COPY app.py .
RUN pip install twisted[mail]
EXPOSE 2525
CMD ["python", "app.py"]
