# Base image: small Python / Базовый образ: небольшой Python
FROM python:3.11-slim

# libgomp1 is needed by LightGBM / libgomp1 нужен для LightGBM
RUN apt-get update && apt-get install -y libgomp1 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install libraries first (Docker caches this step) / Сначала ставим библиотеки (Docker кэширует этот шаг)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy only what the online system needs / Копируем только то, что нужно онлайн-системе
COPY app/ app/
COPY dashboard/ dashboard/
COPY models/ models/
COPY figures/ figures/