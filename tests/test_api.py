from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

fastapi = pytest.importorskip("fastapi")
httpx = pytest.importorskip("httpx")  # TestClient dependency
from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402


def test_health_and_ui():
    with TestClient(app) as client:
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"

        ui = client.get("/ui")
        assert ui.status_code == 200
        assert "磁盘回收" in ui.text


def test_missing_mountpoint_returns_chinese_confirmation_error():
    with TestClient(app) as client:
        response = client.post("/assessments", json={"restart_pids": [1]})
        assert response.status_code == 422
        assert "挂载点" in response.json()["message"]
