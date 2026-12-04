from fastapi import Depends, FastAPI, HTTPException

app = FastAPI()
DOCS = {"d1": {"owner": "alice", "body": "x"}}


def get_current_user() -> str:
    return "alice"


def fetch(doc_id):
    return DOCS[doc_id]


def load(doc_id):
    return fetch(doc_id)


def lookup(doc_id):
    return load(doc_id)


def is_owner(user, doc):
    return doc["owner"] == user


def check(user, doc):
    return is_owner(user, doc)


def require_owner(user, doc):
    if not check(user, doc):
        raise HTTPException(status_code=403)


@app.get("/docs/{doc_id}")
def read_doc(doc_id: str, user: str = Depends(get_current_user)):
    doc = lookup(doc_id)
    require_owner(user, doc)
    return doc


@app.get("/open/{doc_id}")
def read_open(doc_id: str, user: str = Depends(get_current_user)):
    doc = lookup(doc_id)
    return doc  # expect: authz.bola.unbound medium
