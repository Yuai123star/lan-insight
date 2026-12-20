"""测试公共夹具：每条测试使用独立的临时数据库与证据目录，不触碰 data/ 下的真实数据。"""
from __future__ import annotations

import pytest

import app.database as database


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "test.db")
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    monkeypatch.setattr(database, "EVIDENCE_DIR", ev_dir)
    database.init_db()

    from fastapi.testclient import TestClient

    from app.main import app

    # 走回环地址，与真实使用方式一致；真实服务同样只接受回环 Host
    with TestClient(app, base_url="http://127.0.0.1:8000") as c:
        c.evidence_dir = ev_dir
        yield c
