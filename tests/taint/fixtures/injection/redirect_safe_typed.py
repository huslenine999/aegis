from fastapi.responses import RedirectResponse
from fastapi import FastAPI

app = FastAPI()


@app.get("/page/{page}")
def page(page: int):
    return RedirectResponse(f"/items?page={page}")
