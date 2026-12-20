import pytest

import app.database as database
import app.repository as repository


@pytest.fixture
def tmp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "test.db")
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    monkeypatch.setattr(database, "EVIDENCE_DIR", ev_dir)
    database.init_db()
    return tmp_path


def test_relation_flow(tmp_db):
    a = repository.upsert_host("10.0.0.1", hostname="a")
    b = repository.upsert_host("10.0.0.2", hostname="b")

    repository.add_relation(a, b, "可访问 SMB", "share readable")
    out = repository.relations_for_host(a)["out"]
    assert len(out) == 1
    assert out[0]["peer_ip"] == "10.0.0.2"
    assert out[0]["relation"] == "可访问 SMB"
    assert len(repository.relations_for_host(b)["in"]) == 1

    all_rels = repository.all_relations()
    assert len(all_rels) == 1
    assert all_rels[0]["source_ip"] == "10.0.0.1"
    assert all_rels[0]["target_ip"] == "10.0.0.2"

    repository.delete_relation(out[0]["id"])
    assert repository.all_relations() == []


def test_relation_self_ignored(tmp_db):
    a = repository.upsert_host("10.0.0.1")
    repository.add_relation(a, a, "可访问")
    assert repository.all_relations() == []


def test_port_add_and_delete(tmp_db):
    hid = repository.upsert_host("10.0.0.9")
    repository.add_port(hid, 6379, service="redis")
    ports = repository.get_host(hid)["ports"]
    assert len(ports) == 1 and ports[0]["port"] == 6379

    repository.delete_port(ports[0]["id"])
    assert repository.get_host(hid)["ports"] == []


def test_upsert_keeps_existing_fields(tmp_db):
    hid = repository.upsert_host("10.0.0.5", hostname="h", tags="a,b")
    repository.upsert_host("10.0.0.5", mac="00:11:22:33:44:55")
    h = repository.get_host(hid)
    assert h["hostname"] == "h"
    assert h["tags"] == ["a", "b"]
    assert h["mac"] == "00:11:22:33:44:55"
    assert h["created_at"] is not None


def test_credentials_add_and_delete(tmp_db):
    hid = repository.upsert_host("10.0.0.7", hostname="db")
    repository.add_credential(hid, "root", secret_type="password", secret_value="toor", source="config")
    repository.add_credential(None, "svc_backup", secret_type="key", secret_value="-----BEGIN...")
    assert repository.stats()["credentials"] == 2

    host_creds = repository.credentials_for_host(hid)
    assert len(host_creds) == 1 and host_creds[0]["username"] == "root"

    all_creds = repository.all_credentials()
    assert len(all_creds) == 2
    assert all_creds[1]["host_ip"] == "10.0.0.7"
    assert all_creds[0]["host_id"] is None

    repository.delete_credential(host_creds[0]["id"])
    assert repository.credentials_for_host(hid) == []


def test_evidence_file_cleanup(tmp_db):
    ev_dir = database.EVIDENCE_DIR
    hid = repository.upsert_host("10.0.0.8")
    (ev_dir / "one.png").write_bytes(b"png1")
    (ev_dir / "two.png").write_bytes(b"png2")
    repository.add_evidence(hid, "one.png", original_name="a.png", mime="image/png", size=4, note="n1")
    repository.add_evidence(hid, "two.png", original_name="b.png", mime="image/png", size=4, note="n2")
    assert len(repository.evidence_for_host(hid)) == 2

    evs = repository.all_evidence()
    deleted_host = repository.delete_evidence(evs[0]["id"])
    assert deleted_host == hid
    assert len(repository.evidence_for_host(hid)) == 1
    assert not (ev_dir / evs[0]["stored_name"]).exists()

    # 删除主机时，剩余证据文件一并清理
    repository.delete_host(hid)
    assert repository.all_evidence() == []
    assert list(ev_dir.iterdir()) == []
