import pickle
from flask import Flask, request

app = Flask(__name__)


@app.post("/load")
def load():
    return {"obj": repr(pickle.loads(request.get_data()))}  # expect: deser
