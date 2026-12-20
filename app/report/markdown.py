"""将本地情报汇总为 Markdown 研判报告。"""
from __future__ import annotations

from datetime import datetime

_RISK_TEXT = {"high": "🔴 高", "medium": "🟠 中", "low": "🟡 低", "info": "⚪ 提示", "none": "—"}


def _port_table(ports: list[dict]) -> str:
    if not ports:
        return "_暂无端口记录_\n"
    lines = ["| 端口 | 协议 | 状态 | 服务 | 产品 / 版本 |", "| --- | --- | --- | --- | --- |"]
    for p in ports:
        product_version = " / ".join(x for x in (p.get("product"), p.get("version")) if x)
        lines.append(
            f"| {p['port']} | {p.get('protocol', 'tcp')} | {p.get('state', '')} "
            f"| {p.get('service', '')} | {product_version} |"
        )
    return "\n".join(lines) + "\n"


def _finding_table(findings: list[dict]) -> str:
    if not findings:
        return "_未命中已知风险规则_\n"
    lines = ["| 风险 | 规则 | 命中端口 | 研判提示 |", "| --- | --- | --- | --- |"]
    for f in findings:
        ports = ", ".join(str(p) for p in f.get("ports", [])) or "-"
        hint = (f.get("hint") or "").replace("|", "\\|")
        lines.append(
            f"| {_RISK_TEXT.get(f.get('risk'), f.get('risk'))} | {f.get('name', '')} | {ports} | {hint} |"
        )
    return "\n".join(lines) + "\n"


def render_markdown(hosts: list[dict], stats: dict) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    lines: list[str] = []
    lines.append("# 内网情报研判报告")
    lines.append("")
    lines.append(f"> 生成时间：{now}　｜　数据来源：本地 lan-insight 工作台")
    lines.append("")
    lines.append("> ⚠️ 本报告仅用于已获授权的内网测试 / 靶场练习，禁止用于未授权网络。")
    lines.append("")

    lines.append("## 概览")
    lines.append("")
    lines.append(f"- 主机数量：{stats['hosts']}")
    lines.append(f"- 开放端口：{stats['open_ports']}")
    lines.append(f"- 情报记录：{stats['notes']}")
    lines.append(f"- 凭据归档：{stats.get('credentials', 0)} 条（仅记录，未做任何登录 / 验证）")
    lines.append(f"- 证据截图：{stats.get('evidence', 0)} 张")
    rc = stats.get("risk_counts") or {}
    if rc:
        lines.append(
            f"- 风险主机分布：高风险 {rc.get('high', 0)} 台、中风险 {rc.get('medium', 0)} 台、"
            f"低风险 {rc.get('low', 0)} 台、未命中规则 {rc.get('none', 0)} 台"
        )
    if stats["services"]:
        svc = "、".join(f"{name}（{count}）" for name, count in stats["services"])
        lines.append(f"- 服务分布：{svc}")
    lines.append("")

    lines.append("## 主机明细")
    lines.append("")
    if not hosts:
        lines.append("_暂无主机记录_\n")
        return "\n".join(lines)

    for h in hosts:
        tags = ", ".join(h.get("tags") or [])
        roles = "、".join(h.get("roles") or []) or "-"
        lines.append(f"### {h['ip']}")
        lines.append("")
        lines.append(f"- 主机名：{h.get('hostname') or '-'}")
        lines.append(f"- MAC：{h.get('mac') or '-'}")
        lines.append(f"- 操作系统：{h.get('os') or '-'}")
        lines.append(f"- 角色定位：{h.get('role') or '-'}")
        lines.append(f"- 推断角色：{roles}")
        lines.append(f"- 综合风险：{_RISK_TEXT.get(h.get('risk_level') or 'none', '-')}")
        lines.append(f"- 标签：{tags or '-'}")
        if h.get("description"):
            lines.append(f"- 备注：{h['description']}")
        lines.append("")
        lines.append("**攻击面研判**")
        lines.append("")
        lines.append(_finding_table(h.get("findings") or []))
        rels_out = h.get("relations_out") or []
        rels_in = h.get("relations_in") or []
        if rels_out or rels_in:
            lines.append("**主机关系**")
            lines.append("")
            for r in rels_out:
                note = f"：{r['note']}" if r.get("note") else ""
                lines.append(f"- → {r.get('target_ip', '')}（{r.get('relation', '')}）{note}")
            for r in rels_in:
                note = f"：{r['note']}" if r.get("note") else ""
                lines.append(f"- ← {r.get('source_ip', '')}（{r.get('relation', '')}）{note}")
            lines.append("")
        lines.append("**端口与服务**")
        lines.append("")
        lines.append(_port_table(h.get("ports", [])))
        creds = h.get("credentials") or []
        if creds:
            lines.append("**凭据记录**（仅归档，未做登录验证）")
            lines.append("")
            lines.append("| 域 | 用户名 | 类型 | 凭据值 | 来源 | 备注 |")
            lines.append("| --- | --- | --- | --- | --- | --- |")
            for c in creds:
                secret = (c.get("secret_value") or "-").replace("|", "\\|").replace("\n", " ")
                note = (c.get("note") or "-").replace("|", "\\|")
                lines.append(
                    f"| {c.get('domain') or '-'} | {c.get('username') or ''} "
                    f"| {c.get('secret_type') or '-'} | {secret} "
                    f"| {c.get('source') or '-'} | {note} |"
                )
            lines.append("")
        evidence = h.get("evidence") or []
        if evidence:
            lines.append("**证据截图**")
            lines.append("")
            for e in evidence:
                note = f"：{e['note']}" if e.get("note") else ""
                lines.append(
                    f"- [{e.get('original_name') or e.get('stored_name', '')}](/evidence/{e['id']}/file){note}"
                )
            lines.append("")
        notes = h.get("notes", [])
        if notes:
            lines.append("**情报记录**")
            lines.append("")
            for n in notes:
                source = n.get("source") or "manual"
                lines.append(f"- [{n.get('created_at', '')}] ({source}) {n['content']}")
            lines.append("")

    return "\n".join(lines)
