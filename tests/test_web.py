"""Web 路由与访问边界测试。"""
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def _add_host(client, ip, **extra):
    r = client.post("/hosts/new", data={"ip": ip, **extra}, follow_redirects=False)
    assert r.status_code == 303
    return int(r.headers["location"].rsplit("/", 1)[1])


def test_index_and_pages_render(client):
    _add_host(client, "192.168.1.10", hostname="web")
    for path in ("/", "/hosts/new", "/import", "/report", "/credentials", "/topology", "/compliance"):
        r = client.get(path)
        assert r.status_code == 200, path
    assert "lan-insight" in client.get("/").text
    assert "凭据库" in client.get("/").text


def test_import_nmap_xml_and_host_detail(client):
    xml = open("examples/sample_scan.xml", encoding="utf-8").read()
    r = client.post("/import", files={"file": ("scan.xml", xml, "application/xml")}, follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    index = client.get("/").text
    assert "192.168.56.10" in index and "192.168.56.20" in index

    r = client.get("/hosts/1")
    assert r.status_code == 200
    assert "攻击面研判" in r.text and "主机关系" in r.text and "凭据归档" in r.text


def test_import_backup_roundtrip_through_route(client):
    hid = _add_host(client, "10.0.0.1", hostname="a")
    client.post(f"/hosts/{hid}/notes", data={"content": "note-1"})
    blob = client.get("/export/json").content
    assert b'"tool": "lan-insight"' in blob

    r = client.post("/import", files={"file": ("b.json", blob, "application/json")}, follow_redirects=False)
    assert r.status_code == 303
    # 幂等：重复恢复不产生重复笔记
    assert client.get(f"/hosts/{hid}").text.count("note-1") == 1


def test_foreign_host_header_is_rejected(client):
    r = client.get("/", headers={"Host": "evil.example:8000"})
    assert r.status_code == 403
    assert client.get("/").status_code == 200


def test_cross_site_write_is_rejected(client):
    hid = _add_host(client, "10.0.0.2")
    r = client.post(f"/hosts/{hid}/notes", data={"content": "x"}, headers={"Origin": "https://evil.example"},
                    follow_redirects=False)
    assert r.status_code == 403
    r = client.post(f"/hosts/{hid}/notes", data={"content": "y"}, headers={"Sec-Fetch-Site": "cross-site"},
                    follow_redirects=False)
    assert r.status_code == 403
    # 同源写入正常
    r = client.post(f"/hosts/{hid}/notes", data={"content": "ok"}, headers={"Origin": "http://127.0.0.1:8000"},
                    follow_redirects=False)
    assert r.status_code == 303


def test_missing_host_does_not_crash(client):
    r = client.post("/hosts/9999/notes", data={"content": "x"}, follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"]


def test_port_and_relation_ownership(client):
    a = _add_host(client, "10.0.1.1")
    b = _add_host(client, "10.0.1.2")
    client.post(f"/hosts/{a}/ports", data={"port": "445", "service": "smb"})
    port_id = int(client.get(f"/hosts/{a}").text.split("/ports/")[1].split("/delete")[0])
    # 通过 B 主机的路由删 A 的端口：应被忽略
    client.post(f"/hosts/{b}/ports/{port_id}/delete")
    assert "445" in client.get(f"/hosts/{a}").text
    client.post(f"/hosts/{a}/ports/{port_id}/delete")
    assert "445" not in client.get(f"/hosts/{a}").text

    client.post(f"/hosts/{a}/relations", data={"target_id": b, "relation": "可访问 SMB", "note": "n"})
    page = client.get(f"/hosts/{a}").text
    rel_id = int(page.split("/relations/")[1].split("/delete")[0])
    delete_path = f"/hosts/{a}/relations/{rel_id}/delete"
    c = _add_host(client, "10.0.1.3")
    client.post(f"/hosts/{c}/relations/{rel_id}/delete")
    assert delete_path in client.get(f"/hosts/{a}").text
    client.post(delete_path)
    assert delete_path not in client.get(f"/hosts/{a}").text


def test_evidence_requires_real_image(client):
    hid = _add_host(client, "10.0.2.1")
    html = b"<html><script>alert(1)</script>"
    r = client.post(f"/hosts/{hid}/evidence", data={"note": "n"},
                    files=[("files", ("fake.png", html, "image/png")),
                           ("files", ("real.png", PNG, "text/html")),
                           ("files", ("notes.txt", b"hi", "text/plain"))])
    assert r.status_code == 200
    page = client.get(f"/hosts/{hid}").text
    assert page.count('class="ev-card"') == 1 and "real.png" in page
    assert "fake.png(不是有效图片)" in r.text

    ev_id = int(page.split("/evidence/")[1].split("/file")[0])
    f = client.get(f"/evidence/{ev_id}/file")
    assert f.status_code == 200
    assert f.headers["content-type"].startswith("image/png")
    assert f.headers["x-content-type-options"] == "nosniff"
    assert f.content.startswith(b"\x89PNG")

    # 越权删除被忽略，本人删除成功
    other = _add_host(client, "10.0.2.2")
    client.post(f"/hosts/{other}/evidence/{ev_id}/delete")
    assert client.get(f"/evidence/{ev_id}/file").status_code == 200
    client.post(f"/hosts/{hid}/evidence/{ev_id}/delete")
    assert client.get(f"/evidence/{ev_id}/file", follow_redirects=False).status_code == 303


def test_csv_formula_injection_is_neutralised(client):
    _add_host(client, "=HYPERLINK(\"http://x\",\"a\")", hostname="+cmd|' /C calc'!A0", description="@sum(1)")
    text = client.get("/export/csv").text
    assert "'=HYPERLINK" in text and "'+cmd" in text and "'@sum" in text
    row = next(ln for ln in text.splitlines() if "HYPERLINK" in ln)
    assert row.startswith('"\'=HYPERLINK') or row.startswith("'=HYPERLINK")


def test_credential_secret_not_in_page_source(client):
    hid = _add_host(client, "10.0.3.1")
    client.post("/credentials", data={"host_id": hid, "username": "admin", "secret_type": "ntlm",
                                      "secret_value": "S3CR3T-VALUE", "source": "s"}, follow_redirects=False)
    page = client.get("/credentials").text
    assert "admin" in page and "S3CR3T-VALUE" not in page
    assert "NTLM / 哈希" in page
    r = client.get("/credentials/1/reveal")
    assert r.status_code == 200 and r.json()["secret_value"] == "S3CR3T-VALUE"
    assert r.headers["cache-control"] == "no-store"
    # 非法类型回落为 other
    client.post("/credentials", data={"host_id": hid, "username": "u2", "secret_type": "bogus",
                                      "secret_value": ""}, follow_redirects=False)
    assert client.get("/credentials/2/reveal").status_code == 200
    page = client.get("/credentials").text
    assert "bogus" not in page


def test_oversized_import_is_rejected(client, monkeypatch):
    import app.main as m

    monkeypatch.setattr(m, "MAX_IMPORT_SIZE", 16)
    r = client.post("/import", files={"file": ("big.txt", b"x" * 64, "text/plain")}, follow_redirects=False)
    assert r.status_code == 303 and "50MB" in r.headers["location"]


def test_report_mentions_relations_and_evidence(client):
    a = _add_host(client, "10.0.4.1")
    b = _add_host(client, "10.0.4.2")
    client.post(f"/hosts/{a}/relations", data={"target_id": b, "relation": "可访问 SMB", "note": "share"})
    client.post(f"/hosts/{a}/evidence", data={"note": "login"}, files=[("files", ("a.png", PNG, "image/png"))])
    md = client.get("/report/download").text
    assert "→ 10.0.4.2（可访问 SMB）：share" in md
    assert "a.png" in md and "/evidence/" in md
