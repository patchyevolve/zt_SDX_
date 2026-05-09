FROM python:3.12-slim

WORKDIR /service

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apt-get update && apt-get install -y build-essential curl \
    && rm -rf /var/lib/apt/lists/*

COPY apps/ids-service/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the CNNFOLE IDS engine
COPY CNNFOLE /cnnfole

# Copy service code
COPY apps/ids-service/ .

CMD ["python", "main.py"]
