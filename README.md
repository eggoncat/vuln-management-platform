# Vulnerability Management Platform

A small, local vulnerability-management demo built with FastAPI and React.

## Features

- Track assets and vulnerabilities
- Import synthetic scan results from CSV
- Calculate an asset-level risk score
- Cache public CVE metadata for demo use
- Run the full stack locally with Docker Compose

## Quick start

```bash
docker compose up --build
```

- Frontend: http://localhost:3000
- Backend API: http://localhost:8000
- API documentation: http://localhost:8000/docs

## Local development

Backend:

```bash
cd backend
python -m pip install -r requirements.txt
uvicorn app.main:app --reload
```

Frontend:

```bash
cd frontend
npm install
npm start
```

Run backend tests:

```bash
cd backend
python -m pytest
```

The demo data in `data/` is synthetic. No live credentials or real NVD data are required.
