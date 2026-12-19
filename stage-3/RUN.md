# Exposure — Stage 3

Exposure Stage 3 is a standalone HTTP service (Python standard library only) extending Stage 2
with release requirements, exposure `via` top-level packages, dependency-aware plans, and
`as_of` historical reads.

## Build and Run (Docker)

No manual setup is required. Build the image and start the service on `PORT` (default `8080`):

```sh
docker build -t exposure-stage3 . && docker run -e PORT=8080 -p 8080:8080 exposure-stage3
```

State is persisted in `/app/data/exposure.db` inside the container (SQLite in WAL mode with
`synchronous=FULL`) and survives container restarts, including ungraceful shutdowns.

## Run Locally (Python 3.12+)

Uses only the Python standard library:

```sh
PORT=8080 python -u app.py
```

The service listens on `0.0.0.0:$PORT` and exposes `GET /health`. The operations dashboard is
served by the same process at `GET /dashboard` (no token required to load the page).

## Tests

From this directory:

```sh
python -m unittest test_app -v
```

The service tests use `requests`; the dashboard test uses `playwright` when a Chromium browser
is available and is skipped otherwise.
