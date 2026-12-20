from pathlib import Path

import pytest

from app.parsers.nmap_xml import parse_nmap_xml

SAMPLE = Path(__file__).parent / "samples" / "nmap_sample.xml"


def test_parse_sample_hosts():
    hosts = parse_nmap_xml(SAMPLE.read_text(encoding="utf-8"))
    assert len(hosts) == 1  # down 主机应被跳过
    h = hosts[0]
    assert h.ip == "192.168.1.10"
    assert h.mac == "00:11:22:33:44:55"
    assert h.hostname == "web-lab"
    assert h.os == "Linux 5.x"


def test_parse_ports():
    hosts = parse_nmap_xml(SAMPLE.read_text(encoding="utf-8"))
    ports = {p.port: p for p in hosts[0].ports}
    assert set(ports) == {22, 80}
    assert ports[22].service == "ssh"
    assert ports[22].product == "OpenSSH"
    assert ports[22].version == "8.9"
    assert ports[80].protocol == "tcp"
    assert ports[80].state == "open"


def test_invalid_xml_raises():
    with pytest.raises(ValueError):
        parse_nmap_xml("<not-xml>")
