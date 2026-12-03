from django.db import connection
from django.http import JsonResponse
from django.urls import path


def search(request):
    cursor = connection.cursor()
    cursor.execute("SELECT * FROM notes WHERE title LIKE '%%%s%%'" % request.GET["q"])  # expect: sql.dbapi
    return JsonResponse({"rows": cursor.fetchall()})


urlpatterns = [path("search/", search)]
