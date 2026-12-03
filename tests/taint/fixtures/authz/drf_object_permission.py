from rest_framework import permissions, viewsets
from rest_framework.routers import DefaultRouter
from notes.models import Note


class IsOwner(permissions.BasePermission):
    def has_object_permission(self, request, view, obj):
        return obj.owner == request.user


class IsOwnerOrReadOnly(permissions.BasePermission):
    def has_object_permission(self, request, view, obj):
        if request.method in permissions.SAFE_METHODS:
            return True
        return obj.owner == request.user


class NoteViewSet(viewsets.ModelViewSet):  # expect: authz.bola.authn_only medium
    queryset = Note.objects.all()
    permission_classes = [permissions.IsAuthenticated, IsOwner]


class SharedViewSet(viewsets.ModelViewSet):  # expect: authz.bola.authn_only medium  # expect: authz.bola.authn_only medium
    queryset = Note.objects.all()
    permission_classes = [permissions.IsAuthenticated, IsOwnerOrReadOnly]


router = DefaultRouter()
router.register("notes", NoteViewSet)
router.register("shared", SharedViewSet)
urlpatterns = router.urls
