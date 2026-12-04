import jinja2
from fastapi import FastAPI

app = FastAPI()


@app.get("/count/{count}")
def count(count: int):
    return {"html": jinja2.Template(f"{count} items").render()}
