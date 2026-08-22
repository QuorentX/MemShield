# MemShield Backend (Phase 1)

Python FastAPI service for defensive Linux runtime monitoring.

## Quick start

```bash
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1
# Linux:   source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
pytest -v
```

## Package layout

- `app/main.py` — FastAPI factory
- `app/config.py` — settings
- `app/database.py` — SQLAlchemy / SQLite
- `app/collectors/` — system, process, memory-map collectors
- `app/api/` — REST routers
- `app/schemas/` — Pydantic models
- `app/models/` — ORM models
- `tests/` — pytest suite
