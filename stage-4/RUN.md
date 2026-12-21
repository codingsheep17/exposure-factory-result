# Exposure – Stage 4

Exposure Stage 4 is a standalone HTTP service (Python standard library only) extending Stages 1-3
with advisory amendments/withdrawals, late exploit `since`, late scans (up to 14 days behind),
`known`+`as_of` historical reads, accepted risk, and import upgrade from Stage 3 exports.

## Build and Run (Docker)

```sh
docker build -t exposure-stage4 . && docker run -e PORT=8080 -p 8080:8080 exposure-stage4
```

State is persisted in `/app/data/exposure.db` inside the container (SQLite in WAL mode with
`synchronous=FULL`) and survives container restarts, including ungraceful shutdowns.

## Run Locally (Python 3.12+)

```sh
PORT=8080 python -u app.py
```

The service listens on `0.0.0.0:$PORT` and exposes `GET /health`. The operations dashboard is
served by the same process at `GET /dashboard`.

## Tests

```sh
python -m unittest test_app -v
```