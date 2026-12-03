from urllib.request import urlopen
from fastapi import FastAPI

app = FastAPI()


@app.get("/preview")
def preview(target: str):
    return {"body": urlopen(target).read()}  # expect: ssrf
