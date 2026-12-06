FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Exact versions from the lockfile: rebuilding the same commit gives the same image.
COPY requirements.txt requirements-lock.txt ./
RUN pip install -r requirements.txt -c requirements-lock.txt

COPY . .

# Run as a non-root user (uid 1000 so bind-mounted ./logs and ./data stay
# writable for the host's uid 1000). Only those two directories are writable;
# the application code stays owned by root.
RUN useradd --system --uid 1000 --create-home appuser \
    && mkdir -p /app/logs /app/data \
    && chown appuser:appuser /app/logs /app/data

USER appuser

EXPOSE 2222 8080

# Gunicorn (gthread) instead of the Werkzeug dev server: one worker with a
# thread pool serves the Socket.IO long-polling fallback, and the background
# log/geo threads keep working unchanged. Binds to $PORT (default 8080).
CMD ["gunicorn", "--config", "gunicorn.conf.py", "dashboard.app:app"]
