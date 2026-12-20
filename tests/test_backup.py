import app.backup as backup
import app.database as database
import app.repository as repository


def _setup(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "test.db")
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    monkeypatch.setattr(database, "EVIDENCE_DIR", ev_dir)
    database.init_db()


def _seed():
    a = repository.upsert_host("192.168.56.10", hostname="web", tags="web,lab")
    b = repository.upsert_host("192.168.56.20", hostname="dc")
    repository.add_port(a, 22, service="ssh")
    repository.add_note(a, "发现可匿名访问的共享", source="manual")
    repository.add_relation(a, b, "可访问 SMB", "共享可读")
    repository.add_credential(
        b, "administrator", domain="CORP", secret_type="ntlm",
        secret_value="aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
        source="secretsdump", note="",
    )
    ev = database.EVIDENCE_DIR / "abc.png"
    ev.write_bytes(b"\x89PNG\r\n\x1a\nfake")
    repository.add_evidence(a, "abc.png", original_name="login.png", mime="image/png",
                            size=ev.stat().st_size, note="登录页")


def test_backup_detection(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    assert backup.is_backup(b'{"tool": "lan-insight", "hosts": []}')
    assert not backup.is_backup(b'[{"ip": "1.1.1.1"}]')
    assert not backup.is_backup(b"not json")


def test_backup_roundtrip_is_idempotent(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    _seed()

    payload = backup.build_backup(repository.list_hosts())
    assert payload["tool"] == "lan-insight"
    assert len(payload["hosts"]) == 2
    assert len(payload["relations"]) == 1
    assert len(payload["credentials"]) == 1
    assert len(payload["evidence"]) == 1
    assert payload["evidence"][0]["data_b64"]

    # 模拟换到一台全新机器：清空数据库与证据目录再恢复
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "fresh.db")
    database.DB_PATH.unlink(missing_ok=True)
    database.init_db()
    for f in database.EVIDENCE_DIR.iterdir():
        f.unlink()

    info = backup.restore_backup(payload)
    assert info == {"hosts": 2, "ports": 1, "notes": 1, "relations": 1, "credentials": 1, "evidence": 1}

    hosts = {h["ip"]: h for h in repository.list_hosts()}
    assert hosts["192.168.56.10"]["hostname"] == "web"
    assert hosts["192.168.56.10"]["tags"] == ["web", "lab"]
    a = repository.get_host(hosts["192.168.56.10"]["id"])
    assert [p["port"] for p in a["ports"]] == [22]
    assert a["notes"][0]["content"] == "发现可匿名访问的共享"

    rels = repository.all_relations()
    assert len(rels) == 1
    assert rels[0]["source_ip"] == "192.168.56.10" and rels[0]["target_ip"] == "192.168.56.20"
    assert rels[0]["relation"] == "可访问 SMB" and rels[0]["note"] == "共享可读"

    creds = repository.all_credentials()
    assert len(creds) == 1
    assert creds[0]["username"] == "administrator"
    assert creds[0]["domain"] == "CORP"
    assert creds[0]["host_ip"] == "192.168.56.20"

    evs = repository.all_evidence()
    assert len(evs) == 1
    assert evs[0]["original_name"] == "login.png" and evs[0]["note"] == "登录页"
    stored = database.EVIDENCE_DIR / evs[0]["stored_name"]
    assert stored.read_bytes().startswith(b"\x89PNG")

    # 再恢复一次：内容去重，不产生重复数据
    info2 = backup.restore_backup(payload)
    assert info2 == {"hosts": 2, "ports": 0, "notes": 0, "relations": 0, "credentials": 0, "evidence": 0}
    assert len(repository.all_credentials()) == 1
    assert len(repository.all_relations()) == 1
    assert len(repository.all_evidence()) == 1
