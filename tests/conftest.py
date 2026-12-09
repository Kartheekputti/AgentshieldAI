"""Pytest fixtures providing isolated database, audit log, and FastAPI TestClient."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.config import BASE_DIR, Settings


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    db_path = tmp_path / "test_agentshield.db"
    audit_path = tmp_path / "audit.jsonl"
    return Settings(
        database_url=f"sqlite:///{db_path.as_posix()}",
        audit_log_path=str(audit_path),
        max_upload_size_mb=1,
        train_dataset_path=str(BASE_DIR / "datasets" / "train_dataset.json"),
        test_dataset_path=str(BASE_DIR / "datasets" / "test_dataset.json"),
        model_artifact_path=str(BASE_DIR / "datasets" / "models" / "threat_classifier.joblib"),
        use_hf_transformer=False,
        openai_api_key=None,
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    app = create_app(settings=test_settings)
    with TestClient(app) as test_client:
        yield test_client
