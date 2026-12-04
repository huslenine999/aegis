from pathlib import Path

from fastapi import FastAPI, HTTPException

app = FastAPI()
BASE = Path("/srv/reports")
REPORTS = {"report.html": "text/html", "report.md": "text/markdown"}
RAW = {"raw.json": "application/json"}


@app.get("/reports/{name}")
def report(name: str, raw: bool = False):
    types = RAW if raw else REPORTS
    media_type = types.get(name)
    path = BASE / name
    if not media_type:
        raise HTTPException(status_code=404)
    return path.read_text()
