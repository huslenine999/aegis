from shop.models import Person
from fastapi import FastAPI

app = FastAPI()


@app.get("/people")
def people(last: str):
    return list(Person.objects.raw("SELECT * FROM person WHERE last = '%s'" % last))  # expect: sql.django.raw
