import os
from fastapi import FastAPI

app = FastAPI()


@app.get("/seq/{count}")
def seq(count: int):
    os.system(f"seq {count}")
    return {}
