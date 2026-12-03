from django.urls import path
from rest_framework.permissions import BasePermission
from rest_framework.response import Response
from rest_framework.views import APIView
from notes.models import Note

REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}


class IsOwner(BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.owner == request.user


class NoteView(APIView):
    permission_classes = [IsOwner]

    def get(self, request, pk):
        note = Note.objects.get(pk=pk)
        self.check_object_permissions(request, note)
        return Response({"body": note.body})


class OpenNoteView(APIView):
    def get(self, request, pk):
        note = Note.objects.get(pk=pk)
        return Response({"body": note.body})  # expect: authz.bola.authn_only medium


urlpatterns = [
    path("notes/<int:pk>/", NoteView.as_view()),
    path("open/<int:pk>/", OpenNoteView.as_view()),
]
