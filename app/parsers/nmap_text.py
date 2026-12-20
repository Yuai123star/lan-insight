"""解析 nmap 普通文本输出（nmap -oN）。"""
from __future__ import annotations

import re

from .models import HostInfo, PortInfo

_PORT_RE = re.compile(
    r"^(\d+)/(tcp|udp)\s+(open|filtered|closed|open\|filtered|unfiltered)\s+(\S+)?\s*(.*)$"
)
_HOST_RE = re.compile(r"^Nmap scan report for\s+(.+)$")
_MAC_RE = re.compile(r"^MAC Address:\s+([0-9A-Fa-f:]{17})")
_OS_RE = re.compile(r"^OS details:\s+(.+)$")
_SERVICE_OS_RE = re.compile(r"OS:\s*([^;]+)")


def _split_ip_host(text: str) -> tuple[str, str]:
    """处理 'web-lab (192.168.1.10)' 或 '192.168.1.10' 两种写法。"""
    text = text.strip()
    m = re.match(r"^(.+?)\s+\(([\d.]+)\)$", text)
    if m:
        return m.group(2), m.group(1).strip()
    return text, ""


def _split_product(version_col: str) -> tuple[str, str]:
    version_col = (version_col or "").strip()
    if not version_col:
        return "", ""
    # 去掉末尾的括号补充说明，例如 "OpenSSH 8.9p1 Ubuntu 3ubuntu0.1 (Ubuntu Linux; protocol 2.0)"
    version_col = re.sub(r"\s*\(.*?\)\s*$", "", version_col).strip()
    parts = version_col.split(None, 1)
    product = parts[0]
    version = parts[1] if len(parts) > 1 else ""
    return product, version


def parse_nmap_text(content: str) -> list[HostInfo]:
    hosts: list[HostInfo] = []
    cur: HostInfo | None = None

    for raw in content.splitlines():
        line = raw.strip()
        if not line:
            continue

        m = _HOST_RE.match(line)
        if m:
            if cur:
                hosts.append(cur)
            ip, hostname = _split_ip_host(m.group(1))
            cur = HostInfo(ip=ip, hostname=hostname)
            continue

        if cur is None:
            continue

        m = _MAC_RE.match(line)
        if m:
            cur.mac = m.group(1)
            continue

        m = _OS_RE.match(line)
        if m:
            cur.os = m.group(1).strip()
            continue

        m = _SERVICE_OS_RE.search(line)
        if m and line.startswith("Service Info:"):
            os_name = m.group(1).strip()
            if os_name and not cur.os:
                cur.os = os_name
            continue

        m = _PORT_RE.match(line)
        if m:
            port_num = int(m.group(1))
            service = m.group(4) or ""
            product, version = _split_product(m.group(5))
            cur.ports.append(
                PortInfo(
                    port=port_num,
                    protocol=m.group(2),
                    service=service,
                    product=product,
                    version=version,
                    state=m.group(3),
                )
            )

    if cur:
        hosts.append(cur)

    if not hosts:
        raise ValueError("未在文本中识别到 nmap 扫描结果（缺少 'Nmap scan report' 行）")
    return hosts
