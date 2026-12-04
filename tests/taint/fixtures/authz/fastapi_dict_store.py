from fastapi import Depends, FastAPI, HTTPException, Request

app = FastAPI()
NOTES = {1: {"owner": "alice", "body": "x"}}


def get_current_user(request: Request) -> str:
    user = request.headers.get("x-user")
    if not user:
        raise HTTPException(status_code=401)
    return user


@app.get("/notes/{note_id}")
def read_note(note_id: int, user: str = Depends(get_current_user)):
    note = NOTES.get(note_id)
    if note is None:
        raise HTTPException(status_code=404)
    return note  # expect: authz.bola.authn_only medium


@app.get("/mine/{note_id}")
def read_mine(note_id: int, user: str = Depends(get_current_user)):
    note = NOTES[note_id]
    if note["owner"] != user:
        raise HTTPException(status_code=404)
    return note


@app.delete("/notes/{note_id}")
def delete_note(note_id: int):
    del NOTES[note_id]  # expect: authz.bola.unbound medium
    return {"deleted": note_id}
