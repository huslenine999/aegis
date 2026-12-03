import requests
from fastapi import FastAPI

app = FastAPI()


@app.get("/items/{item_id}")
def item(item_id: int):
    return requests.get(f"https://api.example.com/items/{item_id}", timeout=5).json()
