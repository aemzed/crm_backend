# Flowdesk CRM — Backend

REST API for Flowdesk, a CRM platform. Built with Express and MySQL.

## Stack
Node.js · Express · MySQL (mysql2) · JWT auth · bcrypt · Nodemailer (OTP email) · rate limiting

## Run locally
```bash
cp .env.example .env   # fill in DB credentials, JWT_SECRET, etc.
npm install
npm start
```

Or via Docker: `docker compose up` (see `Dockerfile`).

## Endpoints
- `GET /health` — checks DB connectivity
- `GET /api/docs` — Swagger UI (served from CDN, spec at `/api/openapi.json`)

Password-reset OTP emails log to console instead of sending if SMTP env vars are unset — no mail server needed for local dev.
