import os

from django.http import HttpResponse
from django.urls import path


def kill(request, pid):
    os.system(f"kill {pid}")
    return HttpResponse()


urlpatterns = [path("kill/<int:pid>/", kill)]
