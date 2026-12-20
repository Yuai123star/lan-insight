"""导入格式自动识别：根据文件内容选择对应解析器。"""
from __future__ import annotations

import json
import re

from .httpx_json import parse_httpx_json
from .masscan_json import parse_masscan_json
from .models import HostInfo
from .nmap_grep import parse_nmap_grep
from .nmap_text import parse_nmap_text
from .nmap_xml import parse_nmap_xml

SUPPORTED = "nmap XML (-oX) / nmap 文本 (-oN) / nmap grep (-oG) / masscan JSON (-oJ) / httpx JSON (-json)"


def _decode(content: str | bytes) -> str:
    if isinstance(content, bytes):
        return content.decode("utf-8", errors="replace")
    return content


def detect_format(filename: str, content: str | bytes) -> str:
    text = _decode(content).lstrip()
    if not text:
        return "empty"

    if text.startswith("<") and "<nmaprun" in text[:1000]:
        return "nmap_xml"

    if text[:1] in "[{":
        try:
            data = json.loads(re.sub(r",\s*([\]}])", r"\1", text))
            entries = data if isinstance(data, list) else [data]
            entries = [e for e in entries if isinstance(e, dict)]
            if any("ports" in e for e in entries):
                return "masscan_json"
            if any(k in e for e in entries for k in ("url", "status_code", "tech", "scheme", "webserver")):
                return "httpx_json"
        except json.JSONDecodeError:
            # 可能是 JSONL（每行一个 JSON）
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and any(
                    k in obj for k in ("url", "status_code", "tech", "scheme")
                ):
                    return "httpx_json"

    if "Nmap scan report for" in text:
        return "nmap_text"

    if re.search(r"^Host:\s+\S+", text, re.M) and "Ports:" in text:
        return "nmap_grep"

    return "unknown"


def parse_scan_file(filename: str, content: str | bytes) -> tuple[str, list[HostInfo]]:
    """返回 (格式标识, 主机列表)。无法识别时抛出 ValueError。"""
    fmt = detect_format(filename, content)
    if fmt == "nmap_xml":
        return "nmap XML", parse_nmap_xml(content)
    if fmt == "nmap_text":
        return "nmap 文本", parse_nmap_text(_decode(content))
    if fmt == "nmap_grep":
        return "nmap grep", parse_nmap_grep(_decode(content))
    if fmt == "masscan_json":
        return "masscan JSON", parse_masscan_json(content)
    if fmt == "httpx_json":
        return "httpx JSON", parse_httpx_json(content)
    raise ValueError(f"无法识别的文件格式，支持：{SUPPORTED}")
