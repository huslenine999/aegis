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
