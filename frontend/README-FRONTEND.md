# PhishLens Frontend

This folder contains the complete static frontend for PhishLens, built with HTML, CSS and vanilla JavaScript.

## Pages
- `index.html` — Landing page
- `scanner.html` — URL and text-message scanners, results and report download
- `dashboard.html` — Threat analytics based on saved scans
- `history.html` — Searchable and filterable scan history
- `reports.html` — Downloadable scan reports

## Run locally
Open this folder in VS Code and use the Live Server extension, or serve it using any static web server. Do not open the HTML files directly if browser module/network restrictions cause issues.

## Local preview behaviour
Until the Express backend is connected, scans use a small browser-side preview ruleset and save results in `localStorage`. This is only for frontend testing. The final authoritative detection logic should run on the backend and call the C/C++ URL modules as planned.

## Backend API connection
In `js/main.js`, set `API_BASE` to your backend API base URL, for example:

```js
const API_BASE = "http://localhost:5000/api";
```

The frontend currently sends:

```json
{
  "type": "url",
  "content": "https://example.com"
}
```

to `POST /scans`.

Expected response fields:
- `id`
- `type`
- `content`
- `score` (0–100)
- `findings` (array of `{ title, description, points }`)
- `summary`
- `recommendation`
- `createdAt`

The backend should validate inputs and return safe, structured JSON. The browser-side preview is used if the API is not configured or unavailable.

## Storage note
Local preview history is saved in the current browser's `localStorage`. After backend integration, update the history/dashboard/report data layer to fetch the user's scans from authenticated PostgreSQL-backed endpoints. Do not treat browser localStorage as a production database.
