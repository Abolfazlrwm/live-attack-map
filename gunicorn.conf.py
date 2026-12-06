"""Gunicorn settings for the dashboard (``gunicorn --config gunicorn.conf.py``).

Exactly one worker process: Socket.IO sessions, the replay buffer and the
aggregates live in memory, so a second worker would serve a different view
and break long-polling sessions. A thread pool serves concurrent viewers and
the background log/geolocation threads run inside that single worker.
"""

import os

bind = f"0.0.0.0:{os.environ.get('PORT', '8080')}"
workers = 1
worker_class = "gthread"
threads = int(os.environ.get("GUNICORN_THREADS", "24"))
# Above the Socket.IO ping window so pending long-polls are not killed.
timeout = 120
graceful_timeout = 20
