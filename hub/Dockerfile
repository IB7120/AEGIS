# Base images are pinned by digest; Dependabot proposes updates (.github/dependabot.yml).
# Two images from one file:
#   api    - hub-api and celery-beat. No nmap: the internet-facing side can't scan anything.
#   worker - celery-worker, the only container that runs network scans.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS api

RUN useradd --create-home --uid 10001 dcc
WORKDIR /srv/hub
# Read-only root filesystem in Compose: Python mustn't try to write .pyc files next to the code
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# requirements.lock pins every package, transitive ones too, to a SHA-256 hash: a package
# swapped on PyPI fails the build instead of landing in the image. Regenerate with
#   uv pip compile --python-version 3.12 --generate-hashes requirements.txt -o requirements.lock
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY alembic.ini ./
COPY migrations ./migrations
COPY app ./app

USER dcc
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM api AS worker
USER root
# nmap binary is required by python-nmap for gated Layer 2 scans (TCP connect scans: no raw sockets)
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap \
 && rm -rf /var/lib/apt/lists/*
USER dcc
