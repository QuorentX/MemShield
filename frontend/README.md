# MemShield Frontend (Phase 4)

React + TypeScript + Vite + Tailwind dashboard for **MEMSHIELD**.

## Prerequisites

- Node.js 20+
- Backend running on `http://127.0.0.1:8000`

## Install & run

```bash
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173

The Vite dev server proxies `/api` to the FastAPI backend.

## Pages

| Route | Purpose |
|-------|---------|
| `/` | Overview + scan action |
| `/risk` | Risk charts + top detections |
| `/processes` | Process table |
| `/processes/:pid` | Process detail |
| `/detections` | Detection center |
| `/memory` | Memory maps forensics |
| `/timeline` | Event timeline |
| `/evidence` | Evidence locker |
| `/reports` | Summary export + benign scenarios |

## Build

```bash
npm run build
npm run preview
```
