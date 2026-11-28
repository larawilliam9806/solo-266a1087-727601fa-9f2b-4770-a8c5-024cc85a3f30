"""FastAPI disk-reclamation assessment service."""

from __future__ import annotations

import os
import threading
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse

from .service import AssessmentError, DiskReclamationService
from .ui import HTML_PAGE

app = FastAPI(
    title="Linux Disk Reclamation Assessment API",
    description=(
        "Assess disk space held by deleted but still-open or memory-mapped regular log files. "
        "Scans /proc without signaling or stopping processes."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

service = DiskReclamationService()


def _reap_children_forever() -> None:
    """Reap demo holder children when this process owns their PID entries."""
    while True:
        try:
            while True:
                pid, _status = os.waitpid(-1, os.WNOHANG)
                if pid == 0:
                    break
        except ChildProcessError:
            pass
        time.sleep(1.0)


if os.environ.get("ENABLE_CHILD_REAPER", "false").strip().lower() in {"1", "true", "yes", "on"}:
    threading.Thread(target=_reap_children_forever, name="child-reaper", daemon=True).start()


def _watch_assessments_forever() -> None:
    interval = max(0.5, float(os.environ.get("WATCH_INTERVAL_SECONDS", "2") or "2"))
    while True:
        time.sleep(interval)
        try:
            service.watch_once()
        except Exception:
            # Background monitoring must never terminate the web server.
            pass


if os.environ.get("ENABLE_BACKGROUND_WATCHER", "false").strip().lower() in {"1", "true", "yes", "on"}:
    threading.Thread(target=_watch_assessments_forever, name="assessment-watcher", daemon=True).start()


@app.exception_handler(AssessmentError)
async def assessment_error_handler(_: Request, exc: AssessmentError) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": exc.code,
            "code": exc.code,
            "message": exc.message,
            "detail": exc.message,
            "details": exc.details,
        },
    )


@app.get("/", include_in_schema=False)
def root() -> dict[str, Any]:
    return {
        "service": "linux-disk-reclamation-assessment",
        "status": "ok",
        "docs": "/docs",
        "ui": "/ui",
        "health": "/healthz",
        "demo": "/demo",
        "endpoints": {
            "create_assessment": "POST /assessments",
            "get_assessment": "GET /assessments/{id}?live=true",
            "recheck": "POST /assessments/{id}/recheck",
            "list_assessments": "GET /assessments",
        },
        "notes": [
            "Allocated bytes are st_blocks * 512, not logical st_size.",
            "A device:inode is counted once even when multiple PIDs or FDs and mappings hold it.",
            "A process is a holder if it has an open FD or a memory mapping of the file.",
            "If all holders cannot be enumerated, status is unable_to_confirm.",
        ],
    }


@app.get("/ui", response_class=HTMLResponse, include_in_schema=False)
def operator_ui() -> str:
    return HTML_PAGE


@app.get("/healthz")
@app.get("/health")
@app.get("/api/health")
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/demo")
@app.get("/api/demo")
def demo() -> dict[str, Any]:
    return service.demo_info()


@app.post("/assessments")
@app.post("/assessment")
@app.post("/api/assessments")
@app.post("/api/assessment")
@app.post("/api/v1/assessments")
@app.post("/api/v1/assessment")
@app.post("/assess")
@app.post("/api/assess")
async def create_assessment(request: Request) -> dict[str, Any]:
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    params = service.parse_request(payload, request.query_params)
    return service.create_assessment(params)


@app.get("/assessments")
@app.get("/api/assessments")
@app.get("/api/v1/assessments")
async def list_or_create_assessments(request: Request) -> dict[str, Any]:
    # Convenience for curl/browser probes: GET /assessments?mountpoint=...&pids=1,2
    if request.query_params.get("mountpoint") or request.query_params.get("mount_point") or request.query_params.get("path"):
        params = service.parse_request({}, request.query_params)
        return service.create_assessment(params)
    records = service.list_records()
    return {"assessments": records, "count": len(records)}


@app.api_route("/evaluate", methods=["GET", "POST"])
@app.api_route("/api/evaluate", methods=["GET", "POST"])
@app.api_route("/api/v1/evaluate", methods=["GET", "POST"])
async def evaluate_alias(request: Request) -> dict[str, Any]:
    try:
        payload = await request.json() if request.method == "POST" else {}
    except Exception:
        payload = {}
    params = service.parse_request(payload, request.query_params)
    return service.create_assessment(params)


@app.get("/assessments/{assessment_id}")
@app.get("/assessment/{assessment_id}")
@app.get("/api/assessments/{assessment_id}")
@app.get("/api/assessment/{assessment_id}")
@app.get("/api/v1/assessments/{assessment_id}")
def get_assessment(assessment_id: str, live: bool = True) -> dict[str, Any]:
    return service.get_record(assessment_id, live_check=live)


@app.post("/assessments/{assessment_id}/recheck")
@app.get("/assessments/{assessment_id}/recheck")
@app.post("/assessment/{assessment_id}/recheck")
@app.get("/assessment/{assessment_id}/recheck")
@app.post("/assessments/{assessment_id}/review")
@app.get("/assessments/{assessment_id}/review")
@app.post("/assessments/{assessment_id}/verify")
@app.get("/assessments/{assessment_id}/verify")
@app.post("/assessments/{assessment_id}/reassess")
@app.get("/assessments/{assessment_id}/reassess")
@app.post("/api/assessments/{assessment_id}/recheck")
@app.get("/api/assessments/{assessment_id}/recheck")
@app.post("/api/assessments/{assessment_id}/review")
@app.get("/api/assessments/{assessment_id}/review")
@app.post("/api/v1/assessments/{assessment_id}/recheck")
@app.get("/api/v1/assessments/{assessment_id}/recheck")
@app.post("/recheck/{assessment_id}")
@app.get("/recheck/{assessment_id}")
@app.post("/review/{assessment_id}")
@app.get("/review/{assessment_id}")
@app.post("/verify/{assessment_id}")
@app.get("/verify/{assessment_id}")
def recheck_assessment(assessment_id: str) -> dict[str, Any]:
    return service.recheck(assessment_id)


@app.api_route("/recheck", methods=["GET", "POST"])
@app.api_route("/api/recheck", methods=["GET", "POST"])
@app.api_route("/api/v1/recheck", methods=["GET", "POST"])
async def recheck_by_query(request: Request) -> dict[str, Any]:
    assessment_id = (
        request.query_params.get("assessment_id")
        or request.query_params.get("id")
        or request.query_params.get("assessmentId")
    )
    if not assessment_id and request.method == "POST":
        try:
            body = await request.json()
            if isinstance(body, dict):
                assessment_id = body.get("assessment_id") or body.get("id") or body.get("assessmentId")
        except Exception:
            assessment_id = None
    if not assessment_id:
        raise AssessmentError(422, "missing_assessment_id", "请提供 assessment_id 或 id")
    return service.recheck(str(assessment_id))
