import os
from fastapi import FastAPI

app = FastAPI()


@app.delete("/files/{name}")
def remove(name: str):
    os.remove("/srv/uploads/" + name)  # expect: path
    return {}
