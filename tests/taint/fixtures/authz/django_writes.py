from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import HttpResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404
from django.urls import path
from notes.models import Note


@login_required
def delete_note(request, pk):
    Note.objects.filter(pk=pk).delete()  # expect: authz.bola.authn_only medium
    return HttpResponse(status=204)


@login_required
def delete_checked(request, pk):
    note = get_object_or_404(Note, pk=pk)
    if note.owner != request.user:
        raise PermissionDenied
    note.delete()
    return HttpResponse(status=204)


@login_required
def rename_late(request, pk):
    note = get_object_or_404(Note, pk=pk)
    note.title = request.POST["title"]  # expect: authz.bola.late medium
    if note.owner != request.user:
        return HttpResponseForbidden()
    note.save()
    return HttpResponse()


def update_on_post(request, pk):
    note = get_object_or_404(Note, pk=pk)
    if request.method == "POST":
        note.title = request.POST["title"]  # expect: authz.bola.unbound medium
        note.save()  # expect: authz.bola.unbound medium
    return HttpResponse()


urlpatterns = [
    path("notes/<int:pk>/delete/", delete_note),
    path("checked/<int:pk>/delete/", delete_checked),
    path("notes/<int:pk>/rename/", rename_late),
    path("notes/<int:pk>/update/", update_on_post),
]
