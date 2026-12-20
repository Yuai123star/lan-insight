"""攻击面规则引擎：根据端口/服务指纹给出风险提示与主机角色推断。

规则全部外置在 rules/risk_rules.yaml，本模块只做匹配，不含任何利用逻辑。
"""
from __future__ import annotations

from pathlib import Path

import yaml

RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "risk_rules.yaml"

RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
RISK_LABELS = {"high": "高", "medium": "中", "low": "低", "info": "提示", "none": "未命中"}

_cache: dict = {"mtime": None, "data": None}


def load_rules(path: Path | None = None) -> dict:
    p = Path(path) if path else RULES_PATH
    mtime = p.stat().st_mtime
    if _cache["data"] is None or _cache["mtime"] != mtime:
        with open(p, encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        _cache["data"] = data
        _cache["mtime"] = mtime
    return _cache["data"]


def clear_cache() -> None:
    _cache["data"] = None
    _cache["mtime"] = None


def _lower(value) -> str:
    return str(value or "").strip().lower()


def _port_matches(port: dict, rule: dict) -> bool:
    """单个端口记录是否命中规则（按端口号 / 服务名 / 产品名）。"""
    if _lower(port.get("state") or "open") != "open":
        return False
    try:
        pnum = int(port.get("port"))
    except (TypeError, ValueError):
        pnum = None
    if pnum is not None and pnum in (rule.get("any_ports") or []):
        return True
    svc = _lower(port.get("service"))
    if svc and svc in {_lower(s) for s in (rule.get("any_services") or [])}:
        return True
    product = _lower(port.get("product"))
    if product:
        for kw in rule.get("any_products") or []:
            if _lower(kw) in product:
                return True
    return False


def evaluate_ports(ports: list[dict]) -> list[dict]:
    """返回命中的风险提示列表（按风险等级排序）。

    每条: {rule_id, name, risk, hint, ports: [命中的端口号...]}
    """
    rules = load_rules().get("risk_rules") or []
    findings: list[dict] = []
    for rule in rules:
        matched = [p for p in ports if _port_matches(p, rule)]
        if not matched:
            continue
        port_nums: list[int] = []
        for p in matched:
            try:
                n = int(p.get("port"))
            except (TypeError, ValueError):
                continue
            if n not in port_nums:
                port_nums.append(n)
        findings.append(
            {
                "rule_id": rule.get("id", ""),
                "name": rule.get("name", ""),
                "risk": _lower(rule.get("risk")) or "info",
                "hint": rule.get("hint", ""),
                "ports": sorted(port_nums),
            }
        )
    findings.sort(key=lambda f: (RISK_ORDER.get(f["risk"], 9), f["name"]))
    return findings


def highest_risk(findings: list[dict]) -> str:
    if not findings:
        return "none"
    return min((f["risk"] for f in findings), key=lambda r: RISK_ORDER.get(r, 9))


def infer_roles(ports: list[dict]) -> list[str]:
    """根据端口/服务指纹推断主机角色列表。"""
    roles_def = load_rules().get("roles") or []
    roles: list[str] = []
    open_ports = [p for p in ports if _lower(p.get("state") or "open") == "open"]
    for role in roles_def:
        if any(_port_matches(p, role) for p in open_ports):
            name = role.get("name")
            if name:
                roles.append(name)
    return roles


def risk_counts(items: list[dict]) -> dict:
    """统计风险等级分布；items 为包含 risk_level 字段的字典列表。"""
    counts = {"high": 0, "medium": 0, "low": 0, "none": 0}
    for it in items:
        lv = it.get("risk_level") or "none"
        counts[lv] = counts.get(lv, 0) + 1
    return counts
