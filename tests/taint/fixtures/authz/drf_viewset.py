from rest_framework import permissions, viewsets
from rest_framework.routers import DefaultRouter
from notes.models import Note


class NoteViewSet(viewsets.ReadOnlyModelViewSet):  # expect: authz.bola.authn_only medium  # expect: authz.bola.authn_only medium
    queryset = Note.objects.all()
    permission_classes = [permissions.IsAuthenticated]


class OpenViewSet(viewsets.ModelViewSet):  # expect: authz.bola.unbound medium  # expect: authz.bola.unbound medium  # expect: authz.bola.unbound medium  # expect: authz.bola.unbound medium  # expect: authz.bola.unbound medium
    queryset = Note.objects.all()


router = DefaultRouter()
router.register("notes", NoteViewSet)
router.register("open", OpenViewSet)
urlpatterns = router.urls
