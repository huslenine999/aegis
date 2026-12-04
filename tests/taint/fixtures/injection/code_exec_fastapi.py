from fastapi import FastAPI

app = FastAPI()


@app.post("/run")
def run(source: str):
    exec(source)  # expect: code
    return {}
