import sqlite3
from typing import Annotated

from fastapi import FastAPI, Path

app = FastAPI()
Identifier = Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]+$")]


@app.get("/docs/{doc_id}")
def document(doc_id: Identifier):
    cur = sqlite3.connect("docs.db").cursor()
    cur.execute(f"SELECT body FROM docs WHERE id = '{doc_id}'")
    return {"body": cur.fetchone()}
