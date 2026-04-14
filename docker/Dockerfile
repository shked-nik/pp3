FROM python:3.11-slim
WORKDIR /app

COPY server/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server/ .

EXPOSE 5000
# Запуск от root (безопасно для dev, т.к. контейнер изолирован)
CMD ["python", "app.py"]