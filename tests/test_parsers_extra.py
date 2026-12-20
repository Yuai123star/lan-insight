from app.parsers.detect import detect_format, parse_scan_file
from app.parsers.httpx_json import parse_httpx_json
from app.parsers.masscan_json import parse_masscan_json
from app.parsers.nmap_grep import parse_nmap_grep
from app.parsers.nmap_text import parse_nmap_text

NMAP_TEXT = """Starting Nmap 7.94
Nmap scan report for web-lab (192.168.56.10)
Host is up (0.00042s latency).
MAC Address: 08:00:27:1A:3B:10 (PCS Systemtechnik GmbH)
22/tcp   open  ssh     OpenSSH 8.9p1 Ubuntu 3ubuntu0.1 (Ubuntu Linux; protocol 2.0)
80/tcp   open  http    nginx 1.18.0
8080/tcp open  http-proxy Jetty 9.4.48
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
"""

NMAP_GREP = (
    "Host: 192.168.56.20 (dc-lab)\tStatus: Up\n"
    "Host: 192.168.56.20 (dc-lab)\tPorts: 88/open/tcp//kerberos-sec//Microsoft Windows Kerberos/, "
    "445/open/tcp//microsoft-ds//Windows Server 2019 SMB/, 3389/open/tcp//ms-wbt-server//"
    "\tIgnored State: closed (997)\n"
    "Host: 192.168.56.40 ()\tStatus: Down\n"
)

MASSCAN = """[
{ "ip": "10.0.0.5", "timestamp": "1700000000", "ports": [ {"port": 22, "proto": "tcp", "status": "open", "service": {"name": "ssh", "banner": "OpenSSH 8.2"}}, {"port": 6379, "proto": "tcp", "status": "open", "service": {"name": "redis"}} ] },
{ "ip": "10.0.0.6", "ports": [ {"port": 80, "proto": "tcp", "status": "open", "service": {}} ] },
]
"""

HTTPX = (
    '{"host":"192.168.56.10","port":80,"scheme":"http","url":"http://192.168.56.10",'
    '"status_code":200,"title":"Lab Portal","tech":["nginx","Vue"],"webserver":"nginx 1.18.0"}\n'
    '{"host":"192.168.56.10","port":443,"scheme":"https","url":"https://192.168.56.10",'
    '"status_code":403,"title":"Admin","tech":["Spring"],"webserver":"Apache"}\n'
)


def test_nmap_text():
    hosts = parse_nmap_text(NMAP_TEXT)
    assert len(hosts) == 1
    h = hosts[0]
    assert h.ip == "192.168.56.10"
    assert h.hostname == "web-lab"
    assert h.mac == "08:00:27:1A:3B:10"
    ports = {p.port: p for p in h.ports}
    assert ports[80].service == "http"
    assert ports[80].product == "nginx"
    assert ports[80].version == "1.18.0"
    assert ports[22].version.startswith("8.9p1")


def test_nmap_grep():
    hosts = parse_nmap_grep(NMAP_GREP)
    assert len(hosts) == 1  # Down 主机跳过
    h = hosts[0]
    assert h.ip == "192.168.56.20"
    assert h.hostname == "dc-lab"
    ports = {p.port: p for p in h.ports}
    assert set(ports) == {88, 445, 3389}
    assert ports[445].service == "microsoft-ds"
    assert ports[445].product == "Windows"


def test_masscan_json():
    hosts = parse_masscan_json(MASSCAN)
    ips = sorted(h.ip for h in hosts)
    assert ips == ["10.0.0.5", "10.0.0.6"]
    h5 = next(h for h in hosts if h.ip == "10.0.0.5")
    ports = {p.port: p for p in h5.ports}
    assert set(ports) == {22, 6379}
    assert ports[22].service == "ssh"
    assert ports[6379].service == "redis"


def test_httpx_jsonl():
    hosts = parse_httpx_json(HTTPX)
    assert len(hosts) == 1
    h = hosts[0]
    assert h.ip == "192.168.56.10"
    ports = {p.port: p for p in h.ports}
    assert set(ports) == {80, 443}
    assert ports[80].service == "http"
    assert ports[80].product == "nginx"
    assert any("status=200" in n for n in h.notes)


def test_detect_and_parse():
    assert detect_format("a.xml", "<nmaprun></nmaprun>") == "nmap_xml"
    assert detect_format("a.txt", NMAP_TEXT) == "nmap_text"
    assert detect_format("a.gnmap", NMAP_GREP) == "nmap_grep"
    assert detect_format("a.json", MASSCAN) == "masscan_json"
    assert detect_format("a.jsonl", HTTPX) == "httpx_json"
    fmt, hosts = parse_scan_file("x.txt", NMAP_TEXT)
    assert fmt == "nmap 文本" and len(hosts) == 1
    try:
        parse_scan_file("x.bin", "random content")
        assert False, "should raise"
    except ValueError:
        pass
