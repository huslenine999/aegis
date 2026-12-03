from rest_framework import viewsets
from rest_framework.permissions import IsAuthenticated
from rest_framework.routers import DefaultRouter
from notes.models import Note


class NoteViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)


class SharedViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return self.request.user.notes.all()


router = DefaultRouter()
router.register("notes", NoteViewSet, basename="note")
router.register("shared", SharedViewSet, basename="shared")
urlpatterns = router.urls
