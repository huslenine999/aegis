import requests
from django.urls import path
from rest_framework.response import Response
from rest_framework.views import APIView


class Fetch(APIView):
    def post(self, request):
        return Response({"body": requests.get(request.data["url"]).text})  # expect: ssrf


urlpatterns = [path("fetch/", Fetch.as_view())]
