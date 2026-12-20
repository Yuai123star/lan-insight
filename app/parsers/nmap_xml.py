"""解析 nmap -oX 导出的 XML，归一化为内部数据结构。

仅解析已有结果文件，不在此模块发起扫描。
"""
from __future__ import annotations

from xml.etree import ElementTree as ET

from .models import HostInfo, PortInfo


def _text(el: ET.Element | None, default: str = "") -> str:
    return el.text.strip() if el is not None and el.text else default


def parse_nmap_xml(content: str | bytes) -> list[HostInfo]:
    """解析 nmap XML 内容，返回主机列表。无法解析时抛出 ValueError。"""
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise ValueError(f"XML 解析失败: {exc}") from exc

    hosts: list[HostInfo] = []
    for host_el in root.findall("host"):
        status = host_el.find("status")
        if status is not None and status.get("state") == "down":
            continue

        ip = mac = hostname = os_name = ""
        for addr in host_el.findall("address"):
            addr_type = addr.get("addrtype", "")
            addr_val = addr.get("addr", "")
            if addr_type == "ipv4":
                ip = addr_val
            elif addr_type == "mac":
                mac = addr_val
        if not ip:
            continue

        hn = host_el.find(".//hostname")
        if hn is not None:
            hostname = hn.get("name", "") or ""

        os_match = host_el.find(".//osmatch")
        if os_match is not None:
            os_name = os_match.get("name", "") or ""

        ports: list[PortInfo] = []
        for port_el in host_el.findall(".//port"):
            port_id = port_el.get("portid", "")
            try:
                port_num = int(port_id)
            except (TypeError, ValueError):
                continue
            state_el = port_el.find("state")
            state = state_el.get("state", "open") if state_el is not None else "open"
            svc_el = port_el.find("service")
            service = product = version = ""
            if svc_el is not None:
                service = svc_el.get("name", "") or ""
                product = svc_el.get("product", "") or ""
                version = svc_el.get("version", "") or ""
            ports.append(
                PortInfo(
                    port=port_num,
                    protocol=port_el.get("protocol", "tcp"),
                    service=service,
                    product=product,
                    version=version,
                    state=state,
                )
            )

        hosts.append(HostInfo(ip=ip, mac=mac, hostname=hostname, os=os_name, ports=ports))

    return hosts
