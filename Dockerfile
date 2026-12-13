FROM python:3.11-slim
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN python scripts/seed_db.py && useradd -m app && chown -R app /srv
USER app
EXPOSE 8000 8501
