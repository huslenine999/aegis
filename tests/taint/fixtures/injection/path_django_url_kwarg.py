import os

from django.http import FileResponse
from django.urls import path

BASE = "/srv/files"


def download(request, name):
    return FileResponse(open(os.path.join(BASE, name), "rb"))  # expect: path


urlpatterns = [path("files/<str:name>", download)]
