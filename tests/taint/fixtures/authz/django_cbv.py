from django.contrib.auth.mixins import LoginRequiredMixin
from django.urls import path
from django.views.generic import DeleteView, DetailView, ListView
from notes.models import Note


class NoteDetail(DetailView):  # expect: authz.bola.unbound medium
    model = Note


class MyNoteDetail(LoginRequiredMixin, DetailView):
    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)


class NoteList(LoginRequiredMixin, ListView):  # expect: authz.bola.authn_only medium
    queryset = Note.objects.all()


class MyNoteDelete(LoginRequiredMixin, DeleteView):
    def get_queryset(self):
        return super().get_queryset().filter(owner=self.request.user)


class NoteDelete(LoginRequiredMixin, DeleteView):  # expect: authz.bola.authn_only medium
    model = Note


urlpatterns = [
    path("notes/<int:pk>/", NoteDetail.as_view()),
    path("mine/<int:pk>/", MyNoteDetail.as_view()),
    path("notes/", NoteList.as_view()),
    path("mine/<int:pk>/delete/", MyNoteDelete.as_view()),
    path("notes/<int:pk>/delete/", NoteDelete.as_view()),
]
