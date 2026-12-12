FROM python:3.12-slim
RUN useradd --uid 10001 --create-home app
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
COPY ui ./ui
COPY data ./data
COPY policies ./policies
RUN mkdir -p /app/logs && chown -R 10001:10001 /app/data /app/logs
USER 10001
EXPOSE 8000 8501
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
