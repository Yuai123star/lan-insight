"""解析器统一数据模型。"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class PortInfo:
    port: int
    protocol: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    state: str = "open"


@dataclass
class HostInfo:
    ip: str
    mac: str = ""
    hostname: str = ""
    os: str = ""
    ports: list[PortInfo] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
