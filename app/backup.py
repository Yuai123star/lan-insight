"""JSON 备份：导出 / 识别 / 恢复导入。

备份包含：主机、端口、情报笔记、主机关系、凭据归档、证据截图（base64）。
恢复采用合并策略：主机按 IP 合并；端口/笔记/关系/凭据/证据按内容去重后追加，不删除已有数据。
"""
from __future__ import annotations

import base64
import json
import uuid
from datetime import datetime

from . import database, repository

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}

_IMAGE_SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", ".png", "image/png"),
    (b"\xff\xd8\xff", ".jpg", "image/jpeg"),
    (b"GIF87a", ".gif", "image/gif"),
    (b"GIF89a", ".gif", "image/gif"),
    (b"BM", ".bmp", "image/bmp"),
]


def detect_image(data: bytes) -> tuple[str, str] | None:
    """按文件头识别图片类型，返回 (扩展名, MIME)；无法识别返回 None。

    只信文件内容、不信上传方的扩展名与 Content-Type，避免伪装成图片的
    HTML / SVG 被当作图片存下后又以可执行类型回显。
    """
    for sig, ext, mime in _IMAGE_SIGNATURES:
        if data.startswith(sig):
            return ext, mime
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp", "image/webp"
    return None


def is_backup_payload(data: object) -> bool:
    return isinstance(data, dict) and data.get("tool") == "lan-insight" and isinstance(data.get("hosts"), list)


def is_backup(raw: bytes) -> bool:
    try:
        data = json.loads(raw.decode("utf-8-sig"))
    except Exception:
        return False
    return is_backup_payload(data)


def build_backup(annotated_hosts: list[dict]) -> dict:
    payload: dict = {
        "tool": "lan-insight",
        "format": 2,
        "exported_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "hosts": [],
        "relations": repository.all_relations(),
        "credentials": repository.all_credentials(),
        "evidence": [],
    }
    for h in annotated_hosts:
        detail = repository.get_host(h["id"]) or {}
        payload["hosts"].append({
            "ip": h["ip"], "mac": h.get("mac") or "", "hostname": h.get("hostname") or "",
            "os": h.get("os") or "", "role": h.get("role") or "",
            "description": h.get("description") or "", "tags": h.get("tags") or [],
            "ports": detail.get("ports", []), "notes": detail.get("notes", []),
            "roles_inferred": h.get("roles") or [],
            "risk_level": h.get("risk_level"),
            "findings": h.get("findings") or [],
        })
    for e in repository.all_evidence():
        path = database.EVIDENCE_DIR / e["stored_name"]
        if not path.is_file():
            continue
        payload["evidence"].append({
            "host_ip": e.get("host_ip"), "original_name": e.get("original_name") or "",
            "mime": e.get("mime") or "", "size": e.get("size") or 0,
            "note": e.get("note") or "",
            "data_b64": base64.b64encode(path.read_bytes()).decode("ascii"),
        })
    return payload


def restore_backup(payload: dict) -> dict:
    info = {"hosts": 0, "ports": 0, "notes": 0, "relations": 0, "credentials": 0, "evidence": 0}
    ip_map: dict[str, int] = {}

    for h in payload.get("hosts") or []:
        if not isinstance(h, dict):
            continue
        ip = (h.get("ip") or "").strip()
        if not ip:
            continue
        tags = h.get("tags")
        tag_str = ",".join(tags) if isinstance(tags, list) else (tags or None)
        hid = repository.upsert_host(
            ip=ip, mac=h.get("mac") or "", hostname=h.get("hostname") or "",
            os=h.get("os") or "", role=h.get("role") or "",
            description=h.get("description") or "", tags=tag_str,
        )
        ip_map[ip] = hid
        info["hosts"] += 1

        ports_all = [p for p in (h.get("ports") or []) if isinstance(p, dict) and p.get("port")]
        existing_ports = set()
        for p in repository.get_host(hid)["ports"]:
            try:
                existing_ports.add((int(p["port"]), p.get("protocol") or "tcp"))
            except (TypeError, ValueError):
                pass
        new_ports = []
        for p in ports_all:
            try:
                key = (int(p.get("port")), p.get("protocol") or p.get("proto") or "tcp")
            except (TypeError, ValueError):
                continue
            if key not in existing_ports:
                existing_ports.add(key)
                new_ports.append(p)
        repository.add_ports(hid, new_ports)
        info["ports"] += len(new_ports)

        existing_notes = {n["content"] for n in repository.get_host(hid)["notes"]}
        for n in h.get("notes") or []:
            content = ((n or {}).get("content") or "").strip()
            if content and content not in existing_notes:
                repository.add_note(hid, content, source=(n or {}).get("source") or "manual")
                existing_notes.add(content)
                info["notes"] += 1

    existing_rel = {
        (r["source_id"], r["target_id"], r["relation"], r.get("note") or "")
        for r in repository.all_relations()
    }
    for r in payload.get("relations") or []:
        s = ip_map.get(r.get("source_ip"))
        t = ip_map.get(r.get("target_ip"))
        if not s or not t or s == t:
            continue
        relation = (r.get("relation") or "可访问").strip() or "可访问"
        note = r.get("note") or ""
        key = (s, t, relation, note)
        if key in existing_rel:
            continue
        repository.add_relation(s, t, relation=relation, note=note)
        existing_rel.add(key)
        info["relations"] += 1

    existing_cred = {
        (c.get("host_id"), c.get("username"), c.get("secret_value") or "")
        for c in repository.all_credentials()
    }
    for c in payload.get("credentials") or []:
        username = (c.get("username") or "").strip()
        if not username:
            continue
        hid = ip_map.get(c.get("host_ip")) if c.get("host_ip") else None
        key = (hid, username, c.get("secret_value") or "")
        if key in existing_cred:
            continue
        repository.add_credential(
            hid, username=username, domain=c.get("domain") or "",
            secret_type=c.get("secret_type") or "password",
            secret_value=c.get("secret_value") or "",
            source=c.get("source") or "", note=c.get("note") or "",
        )
        existing_cred.add(key)
        info["credentials"] += 1

    existing_ev = {
        (e["host_id"], e.get("original_name") or "", e.get("size") or 0)
        for e in repository.all_evidence()
    }
    for e in payload.get("evidence") or []:
        hid = ip_map.get(e.get("host_ip"))
        b64 = e.get("data_b64")
        if not hid or not b64:
            continue
        key = (hid, e.get("original_name") or "", e.get("size") or 0)
        if key in existing_ev:
            continue
        try:
            data = base64.b64decode(b64)
        except Exception:
            continue
        kind = detect_image(data)
        if not kind:
            continue
        ext, mime = kind
        database.EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        original_name = e.get("original_name") or f"evidence{ext}"
        stored = f"{uuid.uuid4().hex}{ext}"
        (database.EVIDENCE_DIR / stored).write_bytes(data)
        repository.add_evidence(
            hid, stored, original_name=original_name, mime=mime,
            size=len(data), note=e.get("note") or "",
        )
        existing_ev.add(key)
        info["evidence"] += 1

    return info
