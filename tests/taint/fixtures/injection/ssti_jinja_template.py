import jinja2
from fastapi import FastAPI

app = FastAPI()


@app.get("/greet")
def greet(template: str):
    return {"html": jinja2.Template(template).render()}  # expect: ssti
