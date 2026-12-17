# Exposure — Stage 1

## Build and Run (Docker)

No manual setup is required. Build the image and start the service on `PORT` (default `8080`):

```sh
docker build -t exposure-stage1 . && docker run -e PORT=8080 -p 8080:8080 exposure-stage1
```

State is persisted in `/app/data/exposure.db` inside the container (SQLite in WAL mode with `synchronous=FULL`) and survives container restarts.

## Run Locally (Python 3.12+)

Uses only the Python standard library:

```sh
PORT=8080 python -u app.py
```

The service listens on `0.0.0.0:$PORT` and exposes `GET /health`.
