"""解析 httpx JSON/JSONL 输出（httpx -json）。"""
from __future__ import annotations

import json
import re

from .models import HostInfo, PortInfo

_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _pick_ip(item: dict) -> str:
    for key in ("host", "ip", "input"):
        val = item.get(key)
        if val and _IPV4_RE.match(str(val).strip()):
            return str(val).strip()
    # 没有纯 IP 时退化为域名/输入值
    for key in ("host", "input"):
        val = item.get(key)
        if val:
            s = str(val).strip()
            s = re.sub(r"^https?://", "", s).split("/")[0].split(":")[0]
            if s:
                return s
    return ""


def parse_httpx_json(content: str | bytes) -> list[HostInfo]:
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="replace")
    text = content.strip()
    if not text:
        raise ValueError("文件内容为空")

    items: list[dict] = []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, list):
        items = [x for x in parsed if isinstance(x, dict)]
    elif isinstance(parsed, dict):
        items = [parsed]
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                items.append(obj)

    hosts: dict[str, HostInfo] = {}
    for it in items:
        ip = _pick_ip(it)
        if not ip:
            continue
        host = hosts.setdefault(ip, HostInfo(ip=ip))
        scheme = str(it.get("scheme") or "http").lower()
        port = it.get("port")
        if not port:
            port = 443 if scheme == "https" else 80
        try:
            port_num = int(port)
        except (TypeError, ValueError):
            continue
        webserver = str(it.get("webserver") or "")
        product, version = "", ""
        if webserver:
            parts = webserver.split(None, 2)
            product = parts[0]
            version = parts[1] if len(parts) > 1 else ""
        host.ports.append(
            PortInfo(
                port=port_num, protocol="tcp", service=scheme,
                product=product, version=version, state="open",
            )
        )
        # 把 URL / 状态码 / 标题 / 技术栈整理成情报记录
        parts_note = []
        if it.get("url"):
            parts_note.append(f"url={it['url']}")
        if it.get("status_code") is not None:
            parts_note.append(f"status={it['status_code']}")
        if it.get("title"):
            parts_note.append(f"title={it['title']}")
        tech = it.get("tech")
        if isinstance(tech, list) and tech:
            parts_note.append("tech=" + ",".join(str(t) for t in tech))
        elif isinstance(tech, str) and tech:
            parts_note.append(f"tech={tech}")
        if parts_note:
            host.notes.append("httpx: " + " | ".join(parts_note))

    result = list(hosts.values())
    if not result:
        raise ValueError("httpx JSON 中未解析到记录")
    return result
