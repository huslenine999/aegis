from fastapi.responses import RedirectResponse
from fastapi import FastAPI

app = FastAPI()


@app.get("/go")
def go(next_url: str):
    return RedirectResponse(url=next_url)  # expect: redirect
