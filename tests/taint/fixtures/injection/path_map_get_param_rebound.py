from pathlib import Path

from fastapi import FastAPI, HTTPException

app = FastAPI()
REPORTS = {"report.html": "text/html"}


@app.get("/reports/{name}")
def report(name: str, suffix: str = ""):
    media_type = REPORTS.get(name)
    name = name + suffix
    if not media_type:
        raise HTTPException(status_code=404)
    return (Path("/srv/reports") / name).read_text()  # expect: path
