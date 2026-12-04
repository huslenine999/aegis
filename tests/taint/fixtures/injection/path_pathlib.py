from pathlib import Path
from fastapi import FastAPI

app = FastAPI()

BASE = Path("/srv/files")


@app.get("/view")
def view(name: str):
    return {"text": (BASE / name).read_text()}  # expect: path
