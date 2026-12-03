from rest_framework import viewsets
from rest_framework.permissions import IsAdminUser
from rest_framework.routers import SimpleRouter
from notes.models import Note


class NoteAdminViewSet(viewsets.ModelViewSet):
    queryset = Note.objects.all()
    permission_classes = [IsAdminUser]


router = SimpleRouter()
router.register("admin/notes", NoteAdminViewSet)
urlpatterns = router.urls
