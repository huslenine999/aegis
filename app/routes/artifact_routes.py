import base64
import hashlib
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask
from starlette.types import Receive, Scope, Send

from ..artifact_storage import (
    ArtifactLimitError,
    S3ArtifactStore,
    artifact_key_matches,
    artifact_limits,
    run_directory,
    validate_artifact_sizes,
)
from ..auth import require_role
from ..bac_imports import BAC_ARTIFACTS
from ..database import BASE_DIR, SCANS_DIR
from ..observability import record_artifact_integrity_failure
from ..projects import get_scan_artifact, list_scan_artifacts
from ..reporting import ReportSource
from ..resource_budgets import ResourceLimitError, iter_file_bytes, resource_budgets
from ..web_common import RUN_ARTIFACTS
from .project_routes import _authorized_scan

router = APIRouter()
logger = logging.getLogger("aegis.main")
REPORT_VIEW_STYLE = b"<style>.reveal{opacity:1!important;transform:none!important}</style>"
REPORT_TEMPLATE = (BASE_DIR / "templates" / "report_template.html").read_text()
# Stored reports keep the styles they were rendered with; re-apply the current theme when viewed.
REPORT_THEME_STYLE = re.search(r"<style>.*?</style>", REPORT_TEMPLATE, re.S).group().encode()
# Reports embed scanner output, so only the template's own scripts may run and nothing
# in the page can fetch, post forms, or be framed.
REPORT_SCRIPT_HASHES = " ".join(
    f"'sha256-{base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()}'"
    for script in re.findall(
        r"<script>(.*?)</script>",
        REPORT_TEMPLATE,
        re.S,
    )
)
# Scripts of reports stored before the explain mode and background canvas were removed.
REPORT_SCRIPT_HASHES += (
    " 'sha256-ZFEzltqrQQg67WRgp3xuB2vobeAu6eZAI7qO1QzA5U8='"
    " 'sha256-VspYY/9q4va/Cp7mYIMfPWZOCb+ZEhGBRVTVKgG9sGo='"
)
REPORT_BASE_POLICY = (
    "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src https://fonts.gstatic.com; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
# No sandbox: the report's artifact links need the session cookie, and the policy
# above already blocks every script except the template's own.
REPORT_CSP = f"script-src {REPORT_SCRIPT_HASHES}; {REPORT_BASE_POLICY}"
# Imported research HTML was not rendered by Aegis, so none of its scripts may run.
UNTRUSTED_HTML_CSP = f"sandbox; {REPORT_BASE_POLICY}"


def _file_sha256(path: Path, *, max_bytes: int) -> str:
    digest = hashlib.sha256()
    for chunk in iter_file_bytes(path, max_bytes=max_bytes, chunk_size=1024 * 1024):
        digest.update(chunk)
    return digest.hexdigest()


def _artifact_integrity(metadata: dict, path: Path) -> bool:
    try:
        validate_artifact_sizes([(str(metadata.get("name", "artifact")), metadata["size"])])
        expected_size = int(metadata["size"])
    except (ArtifactLimitError, KeyError, TypeError, ValueError):
        return False
    if metadata.get("backend") == "s3":
        key = metadata.get("storage_key")
        return bool(
            key
            and S3ArtifactStore().verify(key, metadata["size"], metadata["sha256"])
        )
    return (
        path.is_file()
        and path.stat().st_size == metadata["size"]
        and _file_sha256(path, max_bytes=expected_size) == metadata["sha256"]
    )


def _s3_artifact_key_is_valid(metadata: dict, run: dict, project_id: int) -> bool:
    return artifact_key_matches(
        metadata,
        tenant_id=int(run["tenant_id"]),
        project_id=project_id,
        job_id=str(run["job_id"]),
    )


class _ArtifactStreamingResponse(StreamingResponse):
    def __init__(
        self, content: Iterable[bytes], *, cleanup: Callable[[], None] | None = None, **kwargs: Any
    ):
        super().__init__(content, background=BackgroundTask(cleanup) if cleanup else None, **kwargs)
        self._content = content
        self._cleanup = cleanup

    async def stream_response(self, send: Send) -> None:
        try:
            await super().stream_response(send)
        finally:
            close = getattr(self._content, "close", None)
            if close:
                close()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        except BaseException:
            if self._cleanup:
                self._cleanup()
            raise


def _stream_file_response(
    path: Path,
    *,
    media_type: str,
    filename: str,
    cleanup: Callable[[], None] | None = None,
    inline: bool = False,
    aegis_report: bool = False,
):
    response_limit = resource_budgets().max_response_bytes
    try:
        size = path.stat().st_size
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Artifact not found.") from exc
    view_style = ((REPORT_THEME_STYLE if aegis_report else b"") + REPORT_VIEW_STYLE) if inline else b""
    if size + len(view_style) > response_limit:
        raise HTTPException(status_code=413, detail="Response exceeds configured size limit.")
    def body():
        yield from iter_file_bytes(path, max_bytes=response_limit)
        if inline:
            # The signed report remains unchanged; the browser view stays readable
            # when its untrusted inline scripts are blocked by the report CSP.
            yield view_style

    return _ArtifactStreamingResponse(
        body(),
        media_type=media_type,
        headers={
            "Content-Disposition": f'{"inline" if inline else "attachment"}; filename="{filename}"',
            **({"Content-Security-Policy": REPORT_CSP if aegis_report else UNTRUSTED_HTML_CSP} if inline else {}),
        },
        cleanup=cleanup,
    )


def _stream_bundle_response(
    artifacts: Mapping[str, ReportSource],
    *,
    filename: str,
    include_all: bool = False,
):
    SCANS_DIR.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".aegis-bundle-", suffix=".zip", dir=SCANS_DIR
    )
    os.close(descriptor)
    bundle_path = Path(temporary_name)
    try:
        from ..reporting import build_report_bundle_to_path

        build_report_bundle_to_path(artifacts, bundle_path, include_all=include_all)
        response_limit = min(
            resource_budgets().max_response_bytes,
            artifact_limits()["bundle"],
        )
        if bundle_path.stat().st_size > response_limit:
            raise ResourceLimitError(
                f"Report bundle exceeds the response limit of {response_limit} bytes."
            )
    except (ArtifactLimitError, ResourceLimitError, OSError, ValueError) as exc:
        bundle_path.unlink(missing_ok=True)
        if isinstance(exc, (ArtifactLimitError, ResourceLimitError)):
            raise HTTPException(
                status_code=413,
                detail="Report bundle exceeds configured resource limits.",
            ) from exc
        raise
    return _ArtifactStreamingResponse(
        iter_file_bytes(bundle_path, max_bytes=response_limit),
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        cleanup=lambda: bundle_path.unlink(missing_ok=True),
    )


@router.get("/api/projects/{project_id}/scans/{run_id}/artifacts")
def project_scan_artifacts(
    project_id: int, run_id: int, principal=Depends(require_role("viewer"))
):
    run = _authorized_scan(project_id, run_id, principal)
    artifact_types = BAC_ARTIFACTS if run.get("target") == "bac-research" else RUN_ARTIFACTS
    # Stored metadata only: listing must not read every artifact (a large
    # SARIF file, or an S3 object) on each page view. Every download
    # verifies size and SHA-256 before it serves a byte.
    artifacts = [
        {
            **metadata,
            "url": f"/api/projects/{project_id}/scans/{run_id}/artifacts/{metadata['name']}",
        }
        for metadata in list_scan_artifacts(run_id)
        if metadata["name"] in artifact_types
    ]
    if any(item["name"] == "report.html" for item in artifacts):
        artifacts.append(
            {
                "name": "report-bundle.zip",
                "url": f"/api/projects/{project_id}/scans/{run_id}/artifacts/report-bundle.zip",
                "size": None,
                "sha256": None,
            }
        )
    return {"artifacts": artifacts}


@router.get("/api/projects/{project_id}/scans/{run_id}/artifacts/{artifact_name}")
def project_scan_artifact(
    project_id: int,
    run_id: int,
    artifact_name: str,
    principal=Depends(require_role("viewer")),
):
    run = _authorized_scan(project_id, run_id, principal)
    artifact_types = BAC_ARTIFACTS if run.get("target") == "bac-research" else RUN_ARTIFACTS
    report_dir = run_directory(
        SCANS_DIR,
        run["job_id"],
        tenant_id=run.get("tenant_id"),
        project_id=project_id,
    )
    if artifact_name == "report-bundle.zip":
        recorded = list_scan_artifacts(run_id)
        if not recorded or not any(item["name"] == "report.html" for item in recorded):
            raise HTTPException(status_code=404, detail="Report bundle is unavailable.")
        try:
            validate_artifact_sizes(
                (str(metadata.get("name", "artifact")), metadata["size"])
                for metadata in recorded
            )
        except (ArtifactLimitError, KeyError, TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=413,
                detail="Report bundle exceeds configured artifact limits.",
            ) from exc
        artifact_sources: dict[str, ReportSource] = {}
        with tempfile.TemporaryDirectory(prefix="aegis-s3-") as staging_path:
            for metadata in recorded:
                if metadata.get("name") not in artifact_types:
                    record_artifact_integrity_failure()
                    raise HTTPException(
                        status_code=409,
                        detail="Artifact integrity verification failed.",
                    )
                path = report_dir / metadata["name"]
                if metadata.get("backend") == "s3":
                    key = metadata.get("storage_key")
                    if not key or not _s3_artifact_key_is_valid(metadata, run, project_id):
                        record_artifact_integrity_failure()
                        raise HTTPException(
                            status_code=409,
                            detail="Artifact integrity verification failed.",
                        )
                    staged = Path(staging_path) / metadata["name"]
                    try:
                        S3ArtifactStore().download_verified(
                            str(key), metadata["size"], metadata["sha256"], staged
                        )
                    except (OSError, ResourceLimitError, TypeError, ValueError, KeyError) as exc:
                        record_artifact_integrity_failure()
                        raise HTTPException(
                            status_code=409,
                            detail="Artifact integrity verification failed.",
                        ) from exc
                    artifact_sources[metadata["name"]] = staged
                else:
                    if not _artifact_integrity(metadata, path):
                        record_artifact_integrity_failure()
                        raise HTTPException(
                            status_code=409,
                            detail="Artifact integrity verification failed.",
                        )
                    artifact_sources[metadata["name"]] = path
            return _stream_bundle_response(
                artifact_sources,
                filename=f"aegis-{project_id}-{run_id}.zip",
                include_all=run.get("target") == "bac-research",
            )
    media_type = artifact_types.get(artifact_name)
    artifact_path = report_dir / artifact_name
    artifact_metadata = get_scan_artifact(run_id, artifact_name)
    if not media_type or not artifact_metadata:
        raise HTTPException(status_code=404, detail="Artifact not found.")
    if artifact_metadata.get("backend") == "s3":
        try:
            validate_artifact_sizes(
                [(str(artifact_metadata.get("name", "artifact")), artifact_metadata["size"])]
            )
        except (ArtifactLimitError, KeyError, TypeError, ValueError) as exc:
            raise HTTPException(status_code=413, detail="Artifact exceeds configured size limit.") from exc
        if not _s3_artifact_key_is_valid(artifact_metadata, run, project_id):
            record_artifact_integrity_failure()
            raise HTTPException(
                status_code=409,
                detail="Artifact integrity verification failed.",
            )
        key = artifact_metadata.get("storage_key")
        if not key:
            record_artifact_integrity_failure()
            raise HTTPException(status_code=409, detail="Artifact integrity verification failed.")
        if int(artifact_metadata["size"]) > resource_budgets().max_response_bytes:
            raise HTTPException(status_code=413, detail="Response exceeds configured size limit.")
        staging_directory = tempfile.TemporaryDirectory(prefix="aegis-s3-")
        staged = Path(staging_directory.name) / artifact_name
        try:
            try:
                S3ArtifactStore().download_verified(
                    str(key), artifact_metadata["size"], artifact_metadata["sha256"], staged
                )
            except (OSError, ResourceLimitError, TypeError, ValueError, KeyError) as exc:
                record_artifact_integrity_failure()
                raise HTTPException(
                    status_code=409,
                    detail="Artifact integrity verification failed.",
                ) from exc
            return _stream_file_response(
                staged,
                media_type=media_type,
                filename=artifact_name,
                cleanup=staging_directory.cleanup,
                inline=artifact_name == "report.html",
                aegis_report=run.get("target") != "bac-research",
            )
        except BaseException:
            staging_directory.cleanup()
            raise
    if not artifact_path.is_file():
        raise HTTPException(status_code=404, detail="Artifact not found.")
    if not _artifact_integrity(artifact_metadata, artifact_path):
        record_artifact_integrity_failure()
        raise HTTPException(status_code=409, detail="Artifact integrity verification failed.")
    return _stream_file_response(
        artifact_path,
        media_type=media_type,
        filename=artifact_name,
        inline=artifact_name == "report.html",
        aegis_report=run.get("target") != "bac-research",
    )
