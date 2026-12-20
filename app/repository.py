"""数据访问层：主机 / 端口 / 情报记录的增删查改。"""
from __future__ import annotations

from . import database
from .database import get_conn


def normalize_tags(raw: str | None) -> list[str]:
    if not raw:
        return []
    parts = raw.replace("，", ",").replace(";", ",").split(",")
    seen, out = set(), []
    for p in parts:
        t = p.strip()
        if t and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t)
    return out


def upsert_host(
    ip: str,
    mac: str = "",
    hostname: str = "",
    os: str = "",
    role: str = "",
    description: str = "",
    tags: str | None = None,
) -> int:
    """按 IP 去重：存在则更新，不存在则插入，返回 host_id。

    已存在主机时，新结果为空的字段不会覆盖旧值；tags 传入 None 表示保持原标签。
    """
    tag_str = ",".join(normalize_tags(tags)) if tags is not None else None
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM hosts WHERE ip = ?", (ip,)).fetchone()
        if row:
            host_id = row["id"]
            mac = mac or row["mac"] or ""
            hostname = hostname or row["hostname"] or ""
            os = os or row["os"] or ""
            role = role or row["role"] or ""
            description = description or row["description"] or ""
            if tag_str is None:
                tag_str = row["tags"] or ""
            conn.execute(
                """
                UPDATE hosts SET mac=?, hostname=?, os=?, role=?, description=?, tags=?,
                updated_at=datetime('now','localtime')
                WHERE id=?
                """,
                (mac, hostname, os, role, description, tag_str, host_id),
            )
        else:
            cur = conn.execute(
                """
                INSERT INTO hosts (ip, mac, hostname, os, role, description, tags, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now','localtime'), datetime('now','localtime'))
                """,
                (ip, mac, hostname, os, role, description, tag_str or ""),
            )
            host_id = cur.lastrowid
        conn.commit()
        return host_id
    finally:
        conn.close()


def update_host(
    host_id: int,
    ip: str,
    mac: str = "",
    hostname: str = "",
    os: str = "",
    role: str = "",
    description: str = "",
    tags: str | None = None,
) -> None:
    tag_str = ",".join(normalize_tags(tags))
    conn = get_conn()
    try:
        conn.execute(
            """
            UPDATE hosts SET ip=?, mac=?, hostname=?, os=?, role=?, description=?, tags=?,
            updated_at=datetime('now','localtime')
            WHERE id=?
            """,
            (ip, mac, hostname, os, role, description, tag_str, host_id),
        )
        conn.commit()
    finally:
        conn.close()


def delete_host(host_id: int) -> None:
    conn = get_conn()
    try:
        stored = [
            r["stored_name"]
            for r in conn.execute("SELECT stored_name FROM evidence WHERE host_id=?", (host_id,))
        ]
        conn.execute("DELETE FROM hosts WHERE id=?", (host_id,))
        conn.commit()
    finally:
        conn.close()
    for name in stored:
        _remove_evidence_file(name)


def _remove_evidence_file(stored_name: str) -> None:
    if not stored_name:
        return
    path = database.EVIDENCE_DIR / stored_name
    try:
        if path.is_file():
            path.unlink()
    except OSError:
        pass


def get_host(host_id: int) -> dict | None:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM hosts WHERE id=?", (host_id,)).fetchone()
        if not row:
            return None
        host = dict(row)
        host["tags"] = normalize_tags(host.get("tags"))
        host["ports"] = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM ports WHERE host_id=? ORDER BY port", (host_id,)
            )
        ]
        host["notes"] = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM notes WHERE host_id=? ORDER BY created_at DESC, id DESC",
                (host_id,),
            )
        ]
        return host
    finally:
        conn.close()


def list_hosts(search: str = "", tag: str = "") -> list[dict]:
    conn = get_conn()
    try:
        sql = "SELECT * FROM hosts"
        where, params = [], []
        if search:
            where.append("(ip LIKE ? OR hostname LIKE ? OR role LIKE ? OR description LIKE ?)")
            like = f"%{search}%"
            params.extend([like, like, like, like])
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY ip"
        rows = [dict(r) for r in conn.execute(sql, params)]
        count_map = {
            r["host_id"]: r["c"]
            for r in conn.execute(
                "SELECT host_id, COUNT(*) AS c FROM ports WHERE state='open' GROUP BY host_id"
            )
        }
        for h in rows:
            h["tags"] = normalize_tags(h.get("tags"))
            h["open_port_count"] = count_map.get(h["id"], 0)
        if tag:
            rows = [h for h in rows if tag in h["tags"]]
        return rows
    finally:
        conn.close()


def add_port(host_id: int, port: int, protocol: str = "tcp", service: str = "",
             product: str = "", version: str = "", state: str = "open") -> None:
    conn = get_conn()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO ports (host_id, port, protocol, service, product, version, state)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (host_id, port, protocol, service, product, version, state),
        )
        conn.commit()
    finally:
        conn.close()


def add_ports(host_id: int, ports: list[dict]) -> None:
    """批量写入端口（单连接、单事务）。"""
    if not ports:
        return
    conn = get_conn()
    try:
        conn.executemany(
            """
            INSERT OR IGNORE INTO ports (host_id, port, protocol, service, product, version, state)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    host_id,
                    int(p.get("port")),
                    p.get("protocol") or p.get("proto") or "tcp",
                    p.get("service") or "",
                    p.get("product") or "",
                    p.get("version") or "",
                    p.get("state") or "open",
                )
                for p in ports
            ],
        )
        conn.commit()
    finally:
        conn.close()


def ports_by_host() -> dict[int, list[dict]]:
    """返回 {host_id: [端口记录...]}，供列表页与规则引擎使用。"""
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM ports ORDER BY host_id, port").fetchall()
    finally:
        conn.close()
    result: dict[int, list[dict]] = {}
    for r in rows:
        result.setdefault(r["host_id"], []).append(dict(r))
    return result


def add_note(host_id: int, content: str, source: str = "manual") -> None:
    conn = get_conn()
    try:
        conn.execute(
            "INSERT INTO notes (host_id, content, source, created_at) VALUES (?, ?, ?, datetime('now','localtime'))",
            (host_id, content, source),
        )
        conn.commit()
    finally:
        conn.close()


def distinct_services() -> list[str]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT DISTINCT service FROM ports WHERE state='open' AND service <> '' ORDER BY service"
        ).fetchall()
    finally:
        conn.close()
    return [r["service"] for r in rows]


def all_tags() -> list[str]:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT tags FROM hosts").fetchall()
    finally:
        conn.close()
    result: set[str] = set()
    for r in rows:
        result.update(normalize_tags(r["tags"]))
    return sorted(result)


def delete_port(port_id: int, host_id: int | None = None) -> bool:
    """删除端口；传入 host_id 时只允许删除属于该主机的端口。"""
    conn = get_conn()
    try:
        sql, params = "DELETE FROM ports WHERE id=?", [port_id]
        if host_id is not None:
            sql += " AND host_id=?"
            params.append(host_id)
        deleted = conn.execute(sql, params).rowcount
        conn.commit()
        return deleted > 0
    finally:
        conn.close()


def add_relation(source_id: int, target_id: int, relation: str = "可访问", note: str = "") -> None:
    """记录一条主机关系（source 指向 target）。"""
    if source_id == target_id:
        return
    conn = get_conn()
    try:
        conn.execute(
            "INSERT INTO relations (source_id, target_id, relation, note, created_at) "
            "VALUES (?, ?, ?, ?, datetime('now','localtime'))",
            (source_id, target_id, relation.strip() or "可访问", note.strip()),
        )
        conn.commit()
    finally:
        conn.close()


def delete_relation(relation_id: int, host_id: int | None = None) -> bool:
    """删除关系；传入 host_id 时要求该主机是关系的 source 或 target。"""
    conn = get_conn()
    try:
        sql, params = "DELETE FROM relations WHERE id=?", [relation_id]
        if host_id is not None:
            sql += " AND (source_id=? OR target_id=?)"
            params.extend([host_id, host_id])
        deleted = conn.execute(sql, params).rowcount
        conn.commit()
        return deleted > 0
    finally:
        conn.close()


def relations_for_host(host_id: int) -> dict:
    """返回该主机的出向 / 入向关系。"""
    conn = get_conn()
    try:
        out_rows = conn.execute(
            """
            SELECT r.*, h.ip AS peer_ip, h.hostname AS peer_hostname
            FROM relations r JOIN hosts h ON h.id = r.target_id
            WHERE r.source_id = ? ORDER BY r.id DESC
            """,
            (host_id,),
        ).fetchall()
        in_rows = conn.execute(
            """
            SELECT r.*, h.ip AS peer_ip, h.hostname AS peer_hostname
            FROM relations r JOIN hosts h ON h.id = r.source_id
            WHERE r.target_id = ? ORDER BY r.id DESC
            """,
            (host_id,),
        ).fetchall()
    finally:
        conn.close()
    return {"out": [dict(r) for r in out_rows], "in": [dict(r) for r in in_rows]}


def all_relations() -> list[dict]:
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT r.*, s.ip AS source_ip, s.hostname AS source_hostname,
                   t.ip AS target_ip, t.hostname AS target_hostname
            FROM relations r
            JOIN hosts s ON s.id = r.source_id
            JOIN hosts t ON t.id = r.target_id
            ORDER BY r.id DESC
            """
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def add_credential(
    host_id: int | None,
    username: str,
    domain: str = "",
    secret_type: str = "password",
    secret_value: str = "",
    source: str = "",
    note: str = "",
) -> int:
    """归档一条凭据记录（仅记录，不做任何登录 / 验证）。"""
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO credentials (host_id, domain, username, secret_type, secret_value, source, note, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now','localtime'))
            """,
            (host_id, domain.strip(), username.strip(), (secret_type or "password").strip(),
             secret_value, source.strip(), note.strip()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_credential(cred_id: int) -> dict | None:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM credentials WHERE id=?", (cred_id,)).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None


def delete_credential(cred_id: int) -> None:
    conn = get_conn()
    try:
        conn.execute("DELETE FROM credentials WHERE id=?", (cred_id,))
        conn.commit()
    finally:
        conn.close()


def credentials_for_host(host_id: int) -> list[dict]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM credentials WHERE host_id=? ORDER BY id DESC", (host_id,)
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def all_credentials() -> list[dict]:
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT c.*, h.ip AS host_ip, h.hostname AS host_hostname
            FROM credentials c LEFT JOIN hosts h ON h.id = c.host_id
            ORDER BY c.id DESC
            """
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def add_evidence(
    host_id: int,
    stored_name: str,
    original_name: str = "",
    mime: str = "",
    size: int = 0,
    note: str = "",
) -> int:
    conn = get_conn()
    try:
        cur = conn.execute(
            """
            INSERT INTO evidence (host_id, stored_name, original_name, mime, size, note, created_at)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now','localtime'))
            """,
            (host_id, stored_name, original_name, mime, int(size or 0), note.strip()),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_evidence(ev_id: int) -> dict | None:
    conn = get_conn()
    try:
        row = conn.execute("SELECT * FROM evidence WHERE id=?", (ev_id,)).fetchone()
    finally:
        conn.close()
    return dict(row) if row else None


def delete_evidence(ev_id: int, host_id: int | None = None) -> int | None:
    """删除证据记录及本地文件，返回所属 host_id；传入 host_id 时校验归属。"""
    conn = get_conn()
    try:
        sql, params = "SELECT * FROM evidence WHERE id=?", [ev_id]
        if host_id is not None:
            sql += " AND host_id=?"
            params.append(host_id)
        row = conn.execute(sql, params).fetchone()
        if not row:
            return None
        host_id = row["host_id"]
        conn.execute("DELETE FROM evidence WHERE id=?", (ev_id,))
        conn.commit()
    finally:
        conn.close()
    _remove_evidence_file(row["stored_name"])
    return host_id


def evidence_for_host(host_id: int) -> list[dict]:
    conn = get_conn()
    try:
        rows = conn.execute(
            "SELECT * FROM evidence WHERE host_id=? ORDER BY id DESC", (host_id,)
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def all_evidence() -> list[dict]:
    conn = get_conn()
    try:
        rows = conn.execute(
            """
            SELECT e.*, h.ip AS host_ip
            FROM evidence e JOIN hosts h ON h.id = e.host_id
            ORDER BY e.id DESC
            """
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def stats() -> dict:
    conn = get_conn()
    try:
        hosts = conn.execute("SELECT COUNT(*) AS c FROM hosts").fetchone()["c"]
        ports = conn.execute("SELECT COUNT(*) AS c FROM ports WHERE state='open'").fetchone()["c"]
        notes = conn.execute("SELECT COUNT(*) AS c FROM notes").fetchone()["c"]
        credentials = conn.execute("SELECT COUNT(*) AS c FROM credentials").fetchone()["c"]
        evidence = conn.execute("SELECT COUNT(*) AS c FROM evidence").fetchone()["c"]
        svc_rows = conn.execute(
            "SELECT service, COUNT(*) AS c FROM ports WHERE state='open' GROUP BY service ORDER BY c DESC"
        ).fetchall()
    finally:
        conn.close()
    return {
        "hosts": hosts,
        "open_ports": ports,
        "notes": notes,
        "credentials": credentials,
        "evidence": evidence,
        "services": [(r["service"] or "unknown", r["c"]) for r in svc_rows],
    }
