from fastapi import FastAPI

app = FastAPI()


@app.get("/double/{n}")
def double(n: int):
    return {"value": eval(f"{n} * 2")}
