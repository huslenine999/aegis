import subprocess
from fastapi import FastAPI

app = FastAPI()


@app.get("/ls")
def listing(directory: str):
    out = subprocess.run(f"ls -la {directory}", shell=True, capture_output=True)  # expect: cmd
    return {"out": out.stdout.decode()}
