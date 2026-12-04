from fastapi import FastAPI

app = FastAPI()


@app.get("/reports/{report_id}")
def report(report_id: int):
    with open(f"/srv/reports/{report_id}.txt") as handle:
        return {"text": handle.read()}
