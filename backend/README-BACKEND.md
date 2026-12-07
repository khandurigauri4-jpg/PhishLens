# PhishLens backend setup

## 1. Configure PostgreSQL

From the project root, create the database:

```bash
createdb phishlens_db
```

If your local PostgreSQL role needs an explicit username, use:

```bash
createdb -U "$(whoami)" phishlens_db
```

Apply the schema:

```bash
psql -d phishlens_db -f database/schema.sql
```

## 2. Configure the backend

```bash
cd backend
cp .env.example .env
```

Open `.env` and replace `YOUR_MAC_USERNAME` in `DATABASE_URL` with the output of:

```bash
whoami
```

Example:
`DATABASE_URL=postgresql://gauri@localhost:5432/phishlens_db`

If your local PostgreSQL is configured with a password, use:
`DATABASE_URL=postgresql://USERNAME:PASSWORD@localhost:5432/phishlens_db`

## 3. Install dependencies and build the C/C++ detection engine

```bash
npm install
npm run build:engine
```

The C file contains a Knuth-Morris-Pratt string matching helper. The C++ file uses a `ThreatDetector` class and returns findings with explanations and points.

If the native engine has not been built, the API uses a JavaScript fallback detector so local development can continue.

## 4. Start the server

```bash
npm run dev
```

Open:
- API health: http://localhost:5000/api/health
- Frontend served by Express: http://localhost:5000/

You can also keep using VS Code Live Server on port 5500. The frontend API URL is configured in `frontend/js/main.js` as `http://localhost:5000/api`.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | API and database status |
| POST | `/api/scans` | Analyse and save a URL or message |
| GET | `/api/scans` | Read saved scan history |
| GET | `/api/scans/:id` | Read one scan |
| GET | `/api/analytics` | Threat analytics |

### Example scan request

```json
{
  "type": "message",
  "content": "URGENT! Your bank account is blocked. Verify now and share your OTP."
}
```

## Detection limitations

PhishLens currently uses explainable heuristic pattern checks. It does not query live domain reputation feeds, browse submitted URLs, inspect website content, verify message senders, or use a machine-learning model. A low score is not proof that a link or message is safe. Do not submit passwords, OTPs, or private information.
