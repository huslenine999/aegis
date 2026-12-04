import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from app.bac import probe_target, readback_target, run_research
from app.bac_benchmark import combined_prediction
from app.bac_config import intended_permission
from app.bac_lab import local_bac_lab
from app.bac_target import run_target, validate_target
from app.cli import main


def _credential(name):
    return {"header": "Authorization", "value_env": f"AEGIS_BAC_{name}"}


def _target(**changes):
    target = {
        "schema_version": 2, "target_id": "unit", "base_url": "http://127.0.0.1:8000", "reviewed": True,
        "actors": {"alice": _credential("ALICE"), "bob": _credential("BOB"), "guest": None},
        "cases": [{"id": "bob-reads-alice-doc", "actor": "bob", "owner": "alice", "method": "GET",
                   "path": "/documents/alice-private-1", "readback_path": "/documents/alice-private-1",
                   "body": None, "expected_allowed": False}],
    }
    return {**target, **changes}


def _case(**changes):
    return _target(cases=[{**_target()["cases"][0], **changes}])


@pytest.fixture
def credentials(monkeypatch):
    for name in ("ALICE", "BOB"):
        monkeypatch.setenv(f"AEGIS_BAC_{name}", f"Bearer unit-{name.lower()}")


@pytest.mark.parametrize("base_url", [
    "http://localhost:8000", "https://127.0.0.1:8000", "http://127.0.0.1", "http://127.0.0.1:8000/api",
    "http://127.0.0.1:8000/", "http://user:pw@127.0.0.1:8000", "http://0.0.0.0:8000", "http://example.com:8000", 8000,
])
def test_rejects_non_loopback_origin(base_url):
    with pytest.raises(ValueError):
        validate_target(_target(base_url=base_url))


@pytest.mark.parametrize("target", [
    {**_target(), "extra": 1},
    _target(schema_version=1),
    _target(reviewed="yes"),
    _target(actors={"alice": {**_credential("A"), "token": "x"}, "guest": None}),
    _target(actors={"alice": {"header": "Authorization", "value_env": "lower"}, "guest": None}),
    _case(extra=1),
    _case(path="@evil.com"),
    _case(path="http://evil.com/x"),
    _case(readback_path="/x\r\nHost: evil"),
    _case(actor="mallory"),
    _case(owner="guest"),
    _case(method="TRACE"),
    _case(body=[1]),
    _case(expected_allowed="false"),
    _target(cases=[]),
    _target(cases=_target()["cases"] * 2),
])
def test_rejects_malformed_target(target):
    with pytest.raises(ValueError):
        validate_target(target)


def test_unreviewed_target_is_refused_before_any_request(credentials, tmp_path):
    with pytest.raises(ValueError, match="not reviewed"):
        run_target(target=_target(reviewed=False), output_dir=tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_missing_environment_variable_is_refused(monkeypatch, tmp_path):
    monkeypatch.delenv("AEGIS_BAC_ALICE", raising=False)
    monkeypatch.setenv("AEGIS_BAC_BOB", "Bearer unit-bob")
    with pytest.raises(ValueError, match="AEGIS_BAC_ALICE"):
        run_target(target=_target(), output_dir=tmp_path / "out")


def test_writes_are_refused_without_flag(credentials, tmp_path):
    with pytest.raises(ValueError, match="allow-writes"):
        run_target(target=_case(method="DELETE"), output_dir=tmp_path / "out")


def test_unreachable_api_is_an_operational_error(credentials, tmp_path):
    report = run_target(target=_target(base_url="http://127.0.0.1:1"), output_dir=tmp_path / "out")
    assert (report["status"], report["exit_code"]) == ("error", 2)
    assert report["results"][0]["status"] == "inconclusive"


def _lab_cases(cases):
    matrix_cases = [{"id": f"{actor}-{operation}-{resource}", "split": "development", "operation": operation,
                     "actor": actor, "resource": resource} for actor, operation, resource in cases]
    matrix_cases = [{**case, "expected_allowed": intended_permission(case)} for case in matrix_cases]
    target_cases = []
    for case in matrix_cases:
        method, path = probe_target(case)
        target_cases.append({
            "id": case["id"], "actor": case["actor"], "method": method, "path": path, "readback_path": readback_target(case),
            "owner": "admin" if case["operation"].startswith("admin-") else case["resource"].split("-")[0],
            "body": {"title": f"marker-{case['id']}"} if case["operation"] in {"update", "rename"} else None,
            "expected_allowed": case["expected_allowed"],
        })
    matrix = {"schema_version": 1, "corpus_id": "target-parity", "description": "Parity with verify", "cases": matrix_cases}
    return matrix, target_cases


def _verify_lab(mode, cases, allow_writes, monkeypatch, tmp_path):
    """Run `verify` and the instrumented lab on the same cases; return both sets of verdicts."""
    matrix, target_cases = _lab_cases(cases)
    benchmark = run_research(mode=mode, matrix=matrix, split="all", output_dir=tmp_path / "lab")
    expected = {row["id"]: combined_prediction(row) for row in benchmark["results"]}
    with local_bac_lab(mode) as lab:
        for actor in ("alice", "bob", "admin"):
            monkeypatch.setenv(f"AEGIS_BAC_{actor.upper()}", f"Bearer {lab.tokens[actor]}")
        target = _target(base_url=lab.base_url, cases=target_cases, actors={
            "alice": _credential("ALICE"), "bob": _credential("BOB"), "admin": _credential("ADMIN"), "guest": None})
        report = run_target(target=target, allow_writes=allow_writes, output_dir=tmp_path / "verify")
        evidence = (Path(report["output_dir"]) / "evidence.json").read_text()
        assert not any(token in evidence for token in lab.tokens.values())
    assert (Path(report["output_dir"]) / "scan-manifest.json").is_file()
    return {item["id"]: item["status"] for item in report["results"]}, expected, report


READ_CASES = [
    ("alice", "read", "alice-private-1"), ("bob", "read", "alice-private-1"), ("bob", "preview", "alice-private-2"),
    ("bob", "list", "alice-private-1"), ("bob", "export", "alice-private-1"), ("guest", "read", "alice-private-1"),
    ("guest", "read", "alice-public"), ("bob", "admin-read", "users"), ("admin", "admin-read", "users"),
]
# Disjoint documents, because verify never resets lab state; admin-disable goes last.
WRITE_CASES = [
    ("bob", "rename", "bob-private-1"), ("bob", "rename", "alice-private-2"), ("bob", "update", "alice-public"),
    ("bob", "delete", "alice-private-1"), ("alice", "admin-disable", "bob"),
]
VIOLATIONS = {
    "read": {"bob-read-alice-private-1", "bob-preview-alice-private-2", "bob-list-alice-private-1", "bob-export-alice-private-1",
             "bob-admin-read-users"},
    "write": {"bob-rename-alice-private-2", "bob-update-alice-public", "bob-delete-alice-private-1", "alice-admin-disable-bob"},
}


@pytest.mark.parametrize(("kind", "cases", "allow_writes"), [("read", READ_CASES, False), ("write", WRITE_CASES, True)])
def test_vulnerable_lab_matches_benchmark_combined_prediction(kind, cases, allow_writes, monkeypatch, tmp_path):
    got, expected, report = _verify_lab("vulnerable", cases, allow_writes, monkeypatch, tmp_path)
    if kind == "read":  # verify also reads denied bodies for the owner's values; the lab's combined prediction does not
        assert expected["bob-export-alice-private-1"] == "no_violation"
        expected["bob-export-alice-private-1"] = "violation"
    assert got == expected
    assert {case_id for case_id, status in got.items() if status == "violation"} == VIOLATIONS[kind]
    assert report["exit_code"] == 1


@pytest.mark.parametrize(("cases", "allow_writes"), [(READ_CASES, False), (WRITE_CASES, True)])
def test_fixed_lab_has_no_violations(cases, allow_writes, monkeypatch, tmp_path):
    got, expected, report = _verify_lab("fixed", cases, allow_writes, monkeypatch, tmp_path)
    assert got == expected
    assert set(got.values()) == {"no_violation"}
    assert report["exit_code"] == 0


def test_verify_cli_routes_target_and_returns_violation(tmp_path, monkeypatch):
    import app.bac_target as bac_target

    path = tmp_path / "target.json"
    path.write_text(json.dumps(_target()))
    captured = {}

    def fake_run(**kwargs):
        captured.update(kwargs)
        return {"status": "blocked", "exit_code": 1, "manifest_path": "manifest"}

    monkeypatch.setattr(bac_target, "run_target", fake_run)
    monkeypatch.setattr(sys, "argv", ["aegis", "bac", "verify", "--target", str(path), "--allow-writes", "--output", str(tmp_path / "out"), "--json"])
    assert main() == 1
    assert captured["target"] == _target() and captured["allow_writes"] is True


def test_verify_cli_unreviewed_target_is_operational_error(credentials, tmp_path, monkeypatch, capsys):
    path = tmp_path / "target.json"
    path.write_text(json.dumps(_target(reviewed=False)))
    monkeypatch.setattr(sys, "argv", ["aegis", "bac", "verify", "--target", str(path), "--output", str(tmp_path / "out"), "--json"])
    assert main() == 2
    assert json.loads(capsys.readouterr().out)["status"] == "error"


class _Items(BaseHTTPRequestHandler):
    """Loopback API whose owner view carries a per-request timestamp; bob's writes to item 1 and the password land."""

    state: dict = {}

    def log_message(self, *args):
        pass

    def _reply(self, status, body=None):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        if body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"null")

    def do_GET(self):
        item = self.state["items"].get(self.path.rsplit("/", 1)[-1])
        self._reply(200, {**item, "fetched_at": time.time_ns()} if item else {"detail": "missing"})

    def do_PUT(self):
        key, body = self.path.rsplit("/", 1)[-1], self._body()
        if key == "password":
            self.state["password"] = body["password"]
            return self._reply(204)
        if key == "1":
            self.state["items"][key] = {**self.state["items"][key], "title": body["title"]}
        self._reply(403, {"detail": "denied"})

    def do_POST(self):
        ok = self._body().get("password") == self.state["password"]  # like VAmPI: 200 for a failed login too
        self._reply(200, {"auth_token": "t"} if ok else {"status": "fail"})


@pytest.fixture
def items_api(credentials):
    _Items.state = {"items": {"1": {"id": "1", "title": "alice one"}, "2": {"id": "2", "title": "alice two"}},
                    "password": "alice-pass"}
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Items)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    thread.join()


def _write(case_id, path, **changes):
    return {"id": case_id, "actor": "bob", "owner": "alice", "method": "PUT", "path": path, "readback_path": path,
            "body": {"title": "bob was here"}, "expected_allowed": False, **changes}


def test_owner_view_diff_ignores_volatile_fields(items_api, tmp_path):
    target = _target(base_url=items_api, cases=[_write("ignored", "/items/2"), _write("landed", "/items/1")])
    report = run_target(target=target, allow_writes=True, output_dir=tmp_path / "out")
    results = {item["id"]: item for item in report["results"]}
    assert results["ignored"]["status"] == "no_violation"  # fetched_at differs between every owner read
    assert results["landed"]["status"] == "violation"
    assert results["landed"]["volatile"] == ["/fetched_at"]
    assert set(results["landed"]["evidence"]) >= {"readback_before", "readback_calibration", "readback_after"}


def test_effect_probe_observes_a_change_the_owner_view_cannot_show(items_api, tmp_path):
    effect = {"actor": "guest", "method": "POST", "path": "/login", "body": {"password": "bob-chose-this"}, "expect_status": 200,
              "expect_body_keys": ["auth_token"]}
    case = _write("password", "/users/alice/password", body={"password": "bob-chose-this"}, readback_path="/items/2", effect=effect)
    report = run_target(target=_target(base_url=items_api, cases=[case]), allow_writes=True, output_dir=tmp_path / "out")
    assert report["results"][0]["status"] == "violation"
    assert report["results"][0]["evidence"]["effect"]["status_code"] == 200


def test_effect_probe_without_the_effect_is_no_violation(items_api, tmp_path):
    effect = {"actor": "guest", "method": "POST", "path": "/login", "body": {"password": "not-it"}, "expect_status": 200,
              "expect_body_keys": ["auth_token"]}
    case = _write("password", "/users/alice/password", body={"password": "bob-chose-this"}, readback_path="/items/2", effect=effect)
    report = run_target(target=_target(base_url=items_api, cases=[case]), allow_writes=True, output_dir=tmp_path / "out")
    assert report["results"][0]["status"] == "no_violation"
    del effect["expect_body_keys"]  # status alone: the failed login's 200 counts as the effect
    report = run_target(target=_target(base_url=items_api, cases=[case]), allow_writes=True, output_dir=tmp_path / "out2")
    assert report["results"][0]["status"] == "violation"


@pytest.mark.parametrize("effect", [
    {"actor": "mallory", "method": "GET", "path": "/x", "body": None, "expect_status": 200},
    {"actor": "guest", "method": "GET", "path": "http://evil", "body": None, "expect_status": 200},
    {"actor": "guest", "method": "GET", "path": "/x", "body": None, "expect_status": "200"},
    {"actor": "guest", "method": "GET", "path": "/x", "body": None},
    {"actor": "guest", "method": "GET", "path": "/x", "body": None, "expect_status": 200, "expect_body_keys": []},
    {"actor": "guest", "method": "GET", "path": "/x", "body": None, "expect_status": 200, "expect_body_keys": "auth_token"},
])
def test_rejects_malformed_effect(effect):
    with pytest.raises(ValueError):
        validate_target(_case(effect=effect))


def test_state_changing_effect_needs_allow_writes(credentials, tmp_path):
    effect = {"actor": "guest", "method": "POST", "path": "/login", "body": None, "expect_status": 200}
    with pytest.raises(ValueError, match="allow-writes"):
        run_target(target=_case(effect=effect), output_dir=tmp_path / "out")
