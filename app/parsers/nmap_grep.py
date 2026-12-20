"""解析 nmap grepable 输出（nmap -oG）。"""
from __future__ import annotations

import re

from .models import HostInfo, PortInfo

_HOST_RE = re.compile(r"^Host:\s+([\d.]+)\s+\(([^)]*)\)")
_STATUS_RE = re.compile(r"Status:\s*(\w+)")
_PORTS_RE = re.compile(r"Ports:\s*(.+?)(?:\tIgnored State|$)")
_MAC_RE = re.compile(r"MAC Address:\s+([0-9A-Fa-f:]{17})")
_OS_RE = re.compile(r"OS:\s*([^;\t]+)")


def parse_nmap_grep(content: str) -> list[HostInfo]:
    hosts: dict[str, HostInfo] = {}
    for raw in content.splitlines():
        line = raw.strip()
        if not line.startswith("Host:"):
            continue

        mh = _HOST_RE.match(line)
        if not mh:
            continue
        ip, hostname = mh.group(1), mh.group(2).strip()

        ms = _STATUS_RE.search(line)
        if ms and ms.group(1).lower() != "up":
            continue

        # grep 输出里同一台主机可能有多行（Status 行、Ports 行），按 IP 合并
        host = hosts.setdefault(ip, HostInfo(ip=ip))
        if hostname:
            host.hostname = hostname
        mm = _MAC_RE.search(line)
        if mm:
            host.mac = mm.group(1)
        mo = _OS_RE.search(line)
        if mo:
            host.os = mo.group(1).strip()

        mp = _PORTS_RE.search(line)
        if mp:
            for entry in mp.group(1).split(","):
                fields = entry.strip().split("/")
                if len(fields) < 5:
                    continue
                try:
                    port_num = int(fields[0])
                except ValueError:
                    continue
                state = fields[1] or "open"
                protocol = fields[2] or "tcp"
                service = fields[4] if len(fields) > 4 else ""
                version_col = fields[6] if len(fields) > 6 else ""
                version_col = version_col.strip()
                product, version = "", ""
                if version_col:
                    parts = version_col.split(None, 1)
                    product = parts[0]
                    version = parts[1] if len(parts) > 1 else ""
                host.ports.append(
                    PortInfo(
                        port=port_num, protocol=protocol, service=service,
                        product=product, version=version, state=state,
                    )
                )
    if not hosts:
        raise ValueError("未在文本中识别到 grepable 结果（缺少 'Host: ... Status:' 行）")
    return list(hosts.values())
