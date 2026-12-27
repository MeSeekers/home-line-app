FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir urnetwork websockets
COPY app.py client.py ./
CMD ["python", "app.py"]
