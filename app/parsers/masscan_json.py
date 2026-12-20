"""解析 masscan JSON 输出（masscan -oJ）。"""
from __future__ import annotations

import json
import re

from .models import HostInfo, PortInfo


def parse_masscan_json(content: str | bytes) -> list[HostInfo]:
    if isinstance(content, bytes):
        content = content.decode("utf-8", errors="replace")
    text = content.strip()
    if not text:
        raise ValueError("文件内容为空")

    # masscan 的 JSON 数组元素之间带尾随逗号，需要先清理
    cleaned = re.sub(r",\s*([\]}])", r"\1", text)
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(f"masscan JSON 解析失败: {exc}") from exc

    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("masscan JSON 格式不符合预期")

    hosts: dict[str, HostInfo] = {}
    for entry in data:
        if not isinstance(entry, dict):
            continue
        ip = entry.get("ip") or entry.get("host")
        if not ip:
            continue
        host = hosts.setdefault(ip, HostInfo(ip=str(ip)))
        hostname = entry.get("hostname") or ""
        if hostname and not host.hostname:
            host.hostname = str(hostname)
        for p in entry.get("ports") or []:
            if not isinstance(p, dict):
                continue
            try:
                port_num = int(p.get("port"))
            except (TypeError, ValueError):
                continue
            svc = p.get("service") if isinstance(p.get("service"), dict) else {}
            service_name = svc.get("name") or p.get("service_name") or ""
            banner = svc.get("banner") or ""
            status = str(p.get("status") or "open").lower()
            if status not in ("open", "filtered", "closed"):
                status = "open"
            product, version = "", ""
            if banner:
                parts = str(banner).split(None, 1)
                product = parts[0]
                version = parts[1] if len(parts) > 1 else ""
            host.ports.append(
                PortInfo(
                    port=port_num,
                    protocol=str(p.get("proto") or p.get("protocol") or "tcp"),
                    service=str(service_name),
                    product=product,
                    version=version,
                    state=status,
                )
            )

    result = [h for h in hosts.values() if h.ports]
    if not result:
        raise ValueError("masscan JSON 中未解析到主机端口记录")
    return result
