from django.shortcuts import redirect
from django.urls import path, reverse


def profile(request, username):
    return redirect(reverse("user", kwargs={"username": username}))


urlpatterns = [path("u/<str:username>/", profile)]
