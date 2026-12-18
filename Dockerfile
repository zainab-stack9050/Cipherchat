FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd -m app && mkdir -p instance logs && chown -R app /app
USER app
EXPOSE 8000
# One worker + many threads: live Socket.IO state and rate limits are in memory.
CMD ["sh", "-c", "gunicorn -w 1 --threads 100 -k gthread -b 0.0.0.0:${PORT:-8000} wsgi:app"]
