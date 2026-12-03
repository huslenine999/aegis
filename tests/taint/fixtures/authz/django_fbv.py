from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.urls import path
from notes.models import Note


@login_required
def read_note(request, pk):
    note = get_object_or_404(Note, pk=pk)
    return JsonResponse({"body": note.body})  # expect: authz.bola.authn_only medium


@login_required
def read_mine(request, pk):
    note = get_object_or_404(Note, pk=pk, owner=request.user)
    return JsonResponse({"body": note.body})


@login_required
def read_related(request, pk):
    note = request.user.notes.get(pk=pk)
    return JsonResponse({"body": note.body})


def read_filtered(request, pk):
    note = Note.objects.filter(pk=pk).first()
    return JsonResponse({"body": note.body})  # expect: authz.bola.unbound medium


def read_raw(request, pk):
    rows = Note.objects.raw("SELECT * FROM notes WHERE id = %s", [pk])
    return JsonResponse({"body": [r.body for r in rows]})  # expect: authz.bola.unbound medium


def read_raw_scoped(request, pk):
    rows = Note.objects.raw("SELECT * FROM notes WHERE id = %s AND owner_id = %s", [pk, request.user.id])
    return JsonResponse({"body": [r.body for r in rows]})


urlpatterns = [
    path("notes/<int:pk>/", read_note),
    path("mine/<int:pk>/", read_mine),
    path("related/<int:pk>/", read_related),
    path("filtered/<int:pk>/", read_filtered),
    path("raw/<int:pk>/", read_raw),
    path("raw-mine/<int:pk>/", read_raw_scoped),
]
