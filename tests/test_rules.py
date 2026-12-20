from app import rules


def _port(port, service="", state="open"):
    return {"port": port, "protocol": "tcp", "service": service, "product": "", "version": "", "state": state}


def test_redis_unauthorized_rule():
    findings = rules.evaluate_ports([_port(6379, "redis")])
    assert any(f["rule_id"] == "redis" and f["risk"] == "high" for f in findings)
    assert any(6379 in f["ports"] for f in findings)


def test_filtered_port_not_matched():
    findings = rules.evaluate_ports([_port(6379, "redis", state="filtered")])
    assert findings == []


def test_unknown_port_no_findings():
    assert rules.evaluate_ports([_port(12345, "unknown")]) == []


def test_highest_risk():
    findings = [
        {"rule_id": "a", "name": "a", "risk": "low", "hint": "", "ports": [22]},
        {"rule_id": "b", "name": "b", "risk": "high", "hint": "", "ports": [445]},
    ]
    assert rules.highest_risk(findings) == "high"
    assert rules.highest_risk([]) == "none"


def test_infer_dc_role():
    roles = rules.infer_roles([_port(88, "kerberos-sec"), _port(389, "ldap"), _port(445, "smb")])
    assert "域控候选" in roles
    assert "文件共享" in roles


def test_infer_web_db_roles():
    roles = rules.infer_roles([_port(80, "http"), _port(3306, "mysql")])
    assert "Web 服务" in roles
    assert "数据库" in roles
