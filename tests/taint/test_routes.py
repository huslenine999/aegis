import json
import shutil
from pathlib import Path

import pytest

from app.taint.callgraph import build_callgraph
from app.taint.frameworks import discover_routes
from app.taint.loader import load_project

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).parent / "golden"


def _rows(routes, *, deps=False):
    return [[r.method, r.path, r.handler, *([list(r.dependencies)] if deps else [])] for r in routes]


def _golden(name):
    return json.loads((GOLDEN / f"routes-{name}.json").read_text())


def test_flask_blueprints_prefixes_and_rules(make_project):
    cg = make_project({
        "app/__init__.py": """
            from flask import Flask

            def create_app():
                app = Flask(__name__)
                from app.api import bp as api_bp
                app.register_blueprint(api_bp, url_prefix='/api')
                from app.main import bp
                app.register_blueprint(bp)
                return app
            """,
        "app/api/__init__.py": """
            from flask import Blueprint
            bp = Blueprint('api', __name__, url_prefix='/ignored')
            from app.api import users
            """,
        "app/api/users.py": """
            from app.api import bp

            @bp.route('/users/<int:id>', methods=['GET', 'PUT'])
            def user(id):
                pass

            @bp.post('/users')
            def create():
                pass
            """,
        "app/main/__init__.py": """
            from flask import Blueprint
            bp = Blueprint('main', __name__)

            @bp.route('/')
            @bp.route('/index')
            def index():
                pass

            def legacy(name):
                pass

            bp.add_url_rule('/legacy/<path:name>', 'legacy', legacy, methods=['POST'])
            """,
    })
    assert _rows(discover_routes(cg)) == [
        ["GET", "/", "app.main.index"],
        ["POST", "/api/users", "app.api.users.create"],
        ["GET", "/api/users/{id}", "app.api.users.user"],
        ["PUT", "/api/users/{id}", "app.api.users.user"],
        ["GET", "/index", "app.main.index"],
        ["POST", "/legacy/{name}", "app.main.legacy"],
    ]


def test_fastapi_router_prefixes_and_dependencies(make_project):
    cg = make_project({
        "deps.py": """
            def auth():
                pass

            def admin():
                pass
            """,
        "settings.py": """
            class Settings:
                API_V1_STR: str = "/api/v1"

            settings = Settings()
            """,
        "items.py": """
            from fastapi import APIRouter, Depends
            from deps import admin

            router = APIRouter(prefix="/items", dependencies=[Depends(admin)])

            @router.get("/{id}")
            def read(id: int):
                pass

            @router.api_route("/", methods=["POST", "PUT"])
            def write():
                pass

            def remove(id: int):
                pass

            router.add_api_route("/{id}", remove, methods=["DELETE"])
            """,
        "main.py": """
            from fastapi import APIRouter, Depends, FastAPI
            import items
            from deps import auth
            from settings import settings

            app = FastAPI(dependencies=[Depends(auth)])
            api = APIRouter()
            api.include_router(items.router)
            app.include_router(api, prefix=settings.API_V1_STR)

            @app.delete("/session", dependencies=[Depends(auth)])
            async def logout():
                pass
            """,
    })
    assert _rows(discover_routes(cg), deps=True) == [
        ["POST", "/api/v1/items/", "items.write", ["deps.auth", "deps.admin"]],
        ["PUT", "/api/v1/items/", "items.write", ["deps.auth", "deps.admin"]],
        ["DELETE", "/api/v1/items/{id}", "items.remove", ["deps.auth", "deps.admin"]],
        ["GET", "/api/v1/items/{id}", "items.read", ["deps.auth", "deps.admin"]],
        ["DELETE", "/session", "main.logout", ["deps.auth"]],
    ]


def test_connexion_operation_ids_and_controllers(make_project, tmp_path):
    cg = make_project({
        "config.py": """
            import connexion
            app = connexion.App(__name__, specification_dir='./specs')
            app.add_api('api.yml', base_path='/v2')
            app.add_api('../../outside.yml')
            """,
        "views/__init__.py": "",
        "views/users.py": "def list_users():\n    pass\n",
        "specs/api.yml": """
            openapi: 3.0.1
            servers:
              - url: http://localhost:5000/ignored
            paths:
              /users:
                get:
                  operationId: views.users.list_users
                post:
                  x-openapi-router-controller: views.users
                  operationId: create_user
            """,
    })
    routes = discover_routes(cg)
    assert _rows(routes) == [
        ["GET", "/v2/users", "views.users.list_users"],
        ["POST", "/v2/users", "views.users.create_user"],
    ]
    assert routes[0].file == "specs/api.yml"
    assert routes[0].line == 8


def test_lab_routes_golden(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("")
    shutil.copy(ROOT / "app" / "bac_lab.py", tmp_path / "app" / "bac_lab.py")
    routes = discover_routes(build_callgraph(load_project(tmp_path)))
    assert _rows(routes, deps=True) == _golden("bac-lab")


@pytest.mark.parametrize(
    ("name", "checkout", "deps"),
    [("vampi", "VAmPI", False), ("microblog", "microblog", False), ("fastapi-template", "full-stack-fastapi-template", False)],
)
def test_real_repository_routes_golden(repo, name, checkout, deps):
    routes = discover_routes(build_callgraph(load_project(repo(checkout))))
    assert _rows(routes, deps=deps) == _golden(name)


def test_vampi_golden_covers_every_operation_id(repo):
    spec = (repo("VAmPI") / "openapi_specs" / "openapi3.yml").read_text()
    operation_ids = {line.split(":", 1)[1].strip() for line in spec.splitlines() if "operationId:" in line}
    assert {row[2] for row in _golden("vampi")} == operation_ids


def test_django_urls_include_cbv_and_fbv(make_project):
    cg = make_project({
        "proj/__init__.py": "",
        "notes/__init__.py": "",
        "proj/urls.py": """
            from django.urls import include, path, re_path

            urlpatterns = [
                path("notes/", include("notes.urls")),
                re_path(r"^legacy/(?P<slug>[-\\w]+)/", include("notes.legacy")),
            ]
            """,
        "notes/urls.py": """
            from django.urls import path
            from notes import views

            urlpatterns = [
                path("<int:pk>/", views.NoteDetail.as_view()),
                path("<int:pk>/edit/", views.edit),
            ]
            urlpatterns += [path("mine/", views.Mine.as_view())]
            """,
        "notes/legacy.py": """
            from django.urls import path
            from notes.views import edit

            urlpatterns = [path("x/<str:name>", edit)]
            """,
        "notes/views.py": """
            from django.views import View
            from django.views.generic import DetailView
            from notes.models import Note

            class NoteDetail(DetailView):
                model = Note

            class Mine(View):
                def get(self, request):
                    pass

                def post(self, request):
                    pass

            def edit(request, pk):
                pass
            """,
    })
    assert _rows(discover_routes(cg)) == [
        ["GET", "/legacy/{slug}/x/{name}", "notes.views.edit"],
        ["POST", "/legacy/{slug}/x/{name}", "notes.views.edit"],
        ["GET", "/notes/mine/", "notes.views.Mine.get"],
        ["POST", "/notes/mine/", "notes.views.Mine.post"],
        ["GET", "/notes/{pk}/", "notes.views.NoteDetail.get"],
        ["GET", "/notes/{pk}/edit/", "notes.views.edit"],
        ["POST", "/notes/{pk}/edit/", "notes.views.edit"],
    ]
    assert next(r for r in discover_routes(cg) if r.path == "/notes/{pk}/edit/").safe == ("pk",)


def test_drf_router_viewsets_actions_and_generics(make_project):
    cg = make_project({
        "api.py": """
            from django.urls import include, path
            from rest_framework import generics, viewsets
            from rest_framework.decorators import action, api_view
            from rest_framework.routers import DefaultRouter
            from models import Note

            class NoteViewSet(viewsets.ModelViewSet):
                queryset = Note.objects.all()

                @action(detail=True, methods=["post"], url_path="share")
                def share(self, request, pk=None):
                    pass

            class TagViewSet(viewsets.ReadOnlyModelViewSet):
                lookup_field = "slug"

            class NoteItem(generics.RetrieveDestroyAPIView):
                queryset = Note.objects.all()

            @api_view(["GET", "POST"])
            def ping(request):
                pass

            router = DefaultRouter()
            router.register(r"notes", NoteViewSet)
            router.register("tags", TagViewSet, basename="tag")

            urlpatterns = [
                path("api/", include(router.urls)),
                path("items/<int:pk>/", NoteItem.as_view()),
                path("ping/", ping),
                path("one/<int:pk>/", NoteViewSet.as_view({"get": "retrieve"})),
            ]
            """,
    })
    assert _rows(discover_routes(cg)) == [
        ["GET", "/api/notes/", "api.NoteViewSet.list"],
        ["DELETE", "/api/notes/{pk}/", "api.NoteViewSet.destroy"],
        ["GET", "/api/notes/{pk}/", "api.NoteViewSet.retrieve"],
        ["PATCH", "/api/notes/{pk}/", "api.NoteViewSet.partial_update"],
        ["PUT", "/api/notes/{pk}/", "api.NoteViewSet.update"],
        ["POST", "/api/notes/{pk}/share/", "api.NoteViewSet.share"],
        ["GET", "/api/tags/", "api.TagViewSet.list"],
        ["GET", "/api/tags/{slug}/", "api.TagViewSet.retrieve"],
        ["DELETE", "/items/{pk}/", "api.NoteItem.delete"],
        ["GET", "/items/{pk}/", "api.NoteItem.get"],
        ["GET", "/one/{pk}/", "api.NoteViewSet.retrieve"],
        ["GET", "/ping/", "api.ping"],
        ["POST", "/ping/", "api.ping"],
    ]


def test_aiohttp_route_tables_router_calls_and_views(make_project):
    cg = make_project({
        "app.py": """
            from aiohttp import web

            routes = web.RouteTableDef()

            @routes.get("/notes/{note_id}")
            async def read(request):
                pass

            @routes.view("/items/{id:\\\\d+}")
            class Item(web.View):
                async def get(self):
                    pass

                async def delete(self):
                    pass

            async def index(request):
                pass

            async def login(request):
                pass

            async def drop(request):
                pass

            def make_app():
                app = web.Application()
                app.add_routes(routes)
                app.router.add_get("/", index)
                app.router.add_route("POST", "/login", login)
                app.add_routes([web.delete("/notes/{note_id}", drop)])
                return app
            """,
    })
    assert _rows(discover_routes(cg)) == [
        ["GET", "/", "app.index"],
        ["DELETE", "/items/{id}", "app.Item.delete"],
        ["GET", "/items/{id}", "app.Item.get"],
        ["POST", "/login", "app.login"],
        ["DELETE", "/notes/{note_id}", "app.drop"],
        ["GET", "/notes/{note_id}", "app.read"],
    ]
