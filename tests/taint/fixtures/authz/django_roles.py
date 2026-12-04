from django.contrib.admin.views.decorators import staff_member_required
from django.contrib.auth.decorators import permission_required, user_passes_test
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import path
from notes.models import Note


def is_admin(user):
    return user.is_superuser


@user_passes_test(lambda u: u.is_superuser)
def admin_read(request, pk):
    return JsonResponse({"body": get_object_or_404(Note, pk=pk).body})


@user_passes_test(is_admin)
def helper_read(request, pk):
    return JsonResponse({"body": get_object_or_404(Note, pk=pk).body})


@staff_member_required
def staff_read(request, pk):
    return JsonResponse({"body": get_object_or_404(Note, pk=pk).body})


@permission_required("notes.view_note")
def perm_read(request, pk):
    return JsonResponse({"body": get_object_or_404(Note, pk=pk).body})  # expect: authz.bola.authn_only medium


urlpatterns = [
    path("a/<int:pk>/", admin_read),
    path("h/<int:pk>/", helper_read),
    path("s/<int:pk>/", staff_read),
    path("p/<int:pk>/", perm_read),
]
