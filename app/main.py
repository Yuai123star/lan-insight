"""lan-insight Web 入口。

本地启动：
    python -m app.main
访问：http://127.0.0.1:8000
"""
from __future__ import annotations

import csv
import io
import json
import math
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote, urlparse

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__, backup, database, repository
from . import rules as rules_engine
from .database import init_db
from .parsers.detect import parse_scan_file
from .report.markdown import render_markdown

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

SECRET_TYPES = [
    ("password", "明文密码"),
    ("ntlm", "NTLM / 哈希"),
    ("hash", "其他哈希"),
    ("key", "SSH 私钥"),
    ("ticket", "票据"),
    ("token", "Token"),
    ("other", "其他"),
]
SECRET_TYPE_VALUES = {v for v, _ in SECRET_TYPES}
MAX_EVIDENCE_SIZE = 10 * 1024 * 1024
MAX_IMPORT_SIZE = 50 * 1024 * 1024
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="lan-insight", version=__version__, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
templates = Jinja2Templates(directory=TEMPLATES_DIR)

templates.env.globals["risk_labels"] = rules_engine.RISK_LABELS
templates.env.globals["secret_types"] = SECRET_TYPES
templates.env.globals["secret_type_labels"] = dict(SECRET_TYPES)
templates.env.globals["version"] = __version__


@app.middleware("http")
async def local_only_guard(request: Request, call_next):
    """本地工具的访问边界。

    1. Host 只允许回环地址，阻断 DNS 重绑定（恶意域名解析到 127.0.0.1 后读取本地数据）；
    2. 写操作拒绝跨站来源，阻断浏览器模式下其它网页向本服务发起的 CSRF；
    3. 所有响应禁止 MIME 嗅探。
    """
    host = (request.url.hostname or "").lower()
    if host not in LOCAL_HOSTS:
        return PlainTextResponse("仅允许通过 127.0.0.1 / localhost 访问本工具", status_code=403)
    if request.method in UNSAFE_METHODS:
        if request.headers.get("sec-fetch-site") == "cross-site":
            return PlainTextResponse("已拒绝跨站请求", status_code=403)
        origin = request.headers.get("origin")
        if origin:
            try:
                origin_host = (urlparse(origin).hostname or "").lower()
            except ValueError:
                origin_host = ""
            if origin_host not in LOCAL_HOSTS:
                return PlainTextResponse("已拒绝跨站请求", status_code=403)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


def _render(request: Request, name: str, **context) -> HTMLResponse:
    context.setdefault("active", "")
    context.setdefault("tags", repository.all_tags())
    return templates.TemplateResponse(request, name, context)


def _annotate_hosts(hosts: list[dict], ports_map: dict[int, list[dict]]) -> list[dict]:
    """为每台主机挂上端口、风险研判结果、推断角色。"""
    for h in hosts:
        ports = ports_map.get(h["id"], [])
        h["ports"] = ports
        h["findings"] = rules_engine.evaluate_ports(ports)
        h["risk_level"] = rules_engine.highest_risk(h["findings"])
        h["roles"] = rules_engine.infer_roles(ports)
        h["open_port_count"] = sum(1 for p in ports if (p.get("state") or "open") == "open")
    return hosts


def _stats_with_risk(all_hosts: list[dict]) -> dict:
    stats = repository.stats()
    stats["risk_counts"] = rules_engine.risk_counts(all_hosts)
    return stats


def _report_hosts() -> tuple[list[dict], dict]:
    hosts = _annotate_hosts(repository.list_hosts(), repository.ports_by_host())
    rels = repository.all_relations()
    for h in hosts:
        detail = repository.get_host(h["id"])
        h["notes"] = detail["notes"] if detail else []
        h["relations_out"] = [r for r in rels if r["source_id"] == h["id"]]
        h["relations_in"] = [r for r in rels if r["target_id"] == h["id"]]
        h["credentials"] = repository.credentials_for_host(h["id"])
        h["evidence"] = repository.evidence_for_host(h["id"])
    return hosts, _stats_with_risk(hosts)


@app.get("/", response_class=HTMLResponse)
def index(
    request: Request,
    search: str = "",
    tag: str = "",
    risk: str = "",
    role: str = "",
    service: str = "",
    msg: str = "",
):
    all_hosts = _annotate_hosts(repository.list_hosts(), repository.ports_by_host())
    stats = _stats_with_risk(all_hosts)

    hosts = all_hosts
    if search:
        kw = search.lower()
        hosts = [
            h
            for h in hosts
            if kw
            in " ".join(
                str(x or "") for x in (h["ip"], h["hostname"], h["role"], h["description"], " ".join(h["roles"]))
            ).lower()
        ]
    if tag:
        hosts = [h for h in hosts if tag in h["tags"]]
    if risk:
        hosts = [h for h in hosts if h["risk_level"] == risk]
    if role:
        hosts = [h for h in hosts if role in h["roles"]]
    if service:
        svc = service.lower()
        hosts = [
            h
            for h in hosts
            if any(
                (p.get("service") or "").lower() == svc and (p.get("state") or "open") == "open"
                for p in h["ports"]
            )
        ]

    roles = [r.get("name", "") for r in (rules_engine.load_rules().get("roles") or [])]
    return _render(
        request,
        "index.html",
        active="index",
        hosts=hosts,
        stats=stats,
        search=search,
        tag=tag,
        risk=risk,
        role=role,
        service=service,
        roles=roles,
        services=repository.distinct_services(),
        msg=msg,
    )


@app.get("/hosts/new", response_class=HTMLResponse)
def host_new_form(request: Request):
    return _render(request, "host_form.html", active="new", host=None)


@app.post("/hosts/new")
def host_create(
    request: Request,
    ip: str = Form(...),
    mac: str = Form(""),
    hostname: str = Form(""),
    os: str = Form(""),
    role: str = Form(""),
    description: str = Form(""),
    tags: str = Form(""),
):
    host_id = repository.upsert_host(
        ip=ip.strip(), mac=mac.strip(), hostname=hostname.strip(), os=os.strip(),
        role=role.strip(), description=description.strip(), tags=tags,
    )
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.get("/hosts/{host_id}", response_class=HTMLResponse)
def host_detail(request: Request, host_id: int, msg: str = ""):
    host = repository.get_host(host_id)
    if not host:
        return RedirectResponse("/?msg=主机不存在", status_code=303)
    host["findings"] = rules_engine.evaluate_ports(host["ports"])
    host["risk_level"] = rules_engine.highest_risk(host["findings"])
    host["roles"] = rules_engine.infer_roles(host["ports"])
    host["open_port_count"] = sum(
        1 for p in host["ports"] if (p.get("state") or "open") == "open"
    )
    # 为每个端口单独标注命中的规则与风险等级
    for p in host["ports"]:
        pnum = p.get("port")
        is_open = (p.get("state") or "open") == "open"
        p_findings = (
            [f for f in host["findings"] if pnum in f.get("ports", [])] if is_open else []
        )
        p["findings"] = p_findings
        p["risk_level"] = rules_engine.highest_risk(p_findings)
    other_hosts = [h for h in repository.list_hosts() if h["id"] != host_id]
    return _render(
        request,
        "host_detail.html",
        active="detail",
        host=host,
        relations=repository.relations_for_host(host_id),
        other_hosts=other_hosts,
        credentials=repository.credentials_for_host(host_id),
        evidence=repository.evidence_for_host(host_id),
        msg=msg,
    )


@app.get("/hosts/{host_id}/edit", response_class=HTMLResponse)
def host_edit_form(request: Request, host_id: int):
    host = repository.get_host(host_id)
    if not host:
        return RedirectResponse("/?msg=主机不存在", status_code=303)
    host["tags"] = ", ".join(host["tags"])
    return _render(request, "host_form.html", active="edit", host=host)


@app.post("/hosts/{host_id}/edit")
def host_update(
    host_id: int,
    ip: str = Form(...),
    mac: str = Form(""),
    hostname: str = Form(""),
    os: str = Form(""),
    role: str = Form(""),
    description: str = Form(""),
    tags: str = Form(""),
):
    if not repository.get_host(host_id):
        return RedirectResponse("/?msg=主机不存在", status_code=303)
    repository.update_host(
        host_id=host_id, ip=ip.strip(), mac=mac.strip(), hostname=hostname.strip(),
        os=os.strip(), role=role.strip(), description=description.strip(), tags=tags,
    )
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/delete")
def host_delete(host_id: int):
    repository.delete_host(host_id)
    return RedirectResponse("/?msg=已删除主机", status_code=303)


@app.post("/hosts/{host_id}/notes")
def host_add_note(host_id: int, content: str = Form(...), source: str = Form("manual")):
    if not repository.get_host(host_id):
        return RedirectResponse("/?msg=主机不存在", status_code=303)
    content = content.strip()
    if content:
        repository.add_note(host_id, content, source.strip() or "manual")
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/ports")
def host_add_port(
    host_id: int,
    port: int = Form(...),
    protocol: str = Form("tcp"),
    state: str = Form("open"),
    service: str = Form(""),
    product: str = Form(""),
    version: str = Form(""),
):
    if not repository.get_host(host_id):
        return RedirectResponse("/?msg=主机不存在", status_code=303)
    if not (0 < port <= 65535):
        return RedirectResponse(f"/hosts/{host_id}", status_code=303)
    # 端口 / 协议 / 状态只接受白名单值，避免把任意字符串写进台账
    protocol = protocol.strip().lower() or "tcp"
    if protocol not in {"tcp", "udp", "sctp"}:
        protocol = "tcp"
    state = state.strip().lower() or "open"
    if state not in {"open", "filtered", "closed", "unfiltered", "open|filtered"}:
        state = "open"
    repository.add_port(
        host_id, port, protocol=protocol,
        service=service.strip(), product=product.strip(),
        version=version.strip(), state=state,
    )
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/ports/{port_id}/delete")
def host_delete_port(host_id: int, port_id: int):
    repository.delete_port(port_id, host_id=host_id)
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/relations")
def host_add_relation(
    host_id: int,
    target_id: int = Form(...),
    relation: str = Form("可访问"),
    note: str = Form(""),
):
    if repository.get_host(host_id) and repository.get_host(target_id):
        repository.add_relation(host_id, target_id, relation=relation, note=note)
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.post("/hosts/{host_id}/relations/{relation_id}/delete")
def host_delete_relation(host_id: int, relation_id: int):
    repository.delete_relation(relation_id, host_id=host_id)
    return RedirectResponse(f"/hosts/{host_id}", status_code=303)


@app.get("/credentials", response_class=HTMLResponse)
def credentials_page(request: Request, host_id: str = "", msg: str = ""):
    hosts = repository.list_hosts()
    pid = int(host_id) if host_id.isdigit() else None
    creds = repository.all_credentials()
    if pid is not None:
        creds = [c for c in creds if c.get("host_id") == pid]
    return _render(
        request, "credentials.html", active="credentials",
        credentials=creds, hosts=hosts, selected_host=pid, msg=msg,
    )


@app.post("/credentials")
def credential_add(
    host_id: str = Form(""),
    username: str = Form(...),
    domain: str = Form(""),
    secret_type: str = Form("password"),
    secret_value: str = Form(""),
    source: str = Form(""),
    note: str = Form(""),
):
    username = username.strip()
    if not username:
        return RedirectResponse("/credentials?msg=用户名不能为空", status_code=303)
    hid = int(host_id) if host_id.strip().isdigit() else None
    if hid is not None and not repository.get_host(hid):
        hid = None
    repository.add_credential(
        hid, username=username, domain=domain.strip(),
        secret_type=secret_type if secret_type in SECRET_TYPE_VALUES else "other",
        secret_value=secret_value, source=source.strip(), note=note.strip(),
    )
    if hid is not None:
        return RedirectResponse(f"/hosts/{hid}?msg=已归档凭据#{quote(username)}", status_code=303)
    return RedirectResponse("/credentials?msg=已归档凭据", status_code=303)


@app.get("/credentials/{cred_id}/reveal")
def credential_reveal(cred_id: int):
    """按需读取单条凭据值，使列表页 HTML 源码中不出现任何明文凭据。"""
    cred = repository.get_credential(cred_id)
    if not cred:
        return Response(json.dumps({"detail": "凭据不存在"}), status_code=404, media_type="application/json")
    return Response(
        json.dumps({"secret_value": cred.get("secret_value") or ""}, ensure_ascii=False),
        media_type="application/json; charset=utf-8",
        headers={"Cache-Control": "no-store"},
    )


@app.post("/credentials/{cred_id}/delete")
def credential_delete(cred_id: int, back: str = Form("")):
    repository.delete_credential(cred_id)
    if back.startswith("/") and not back.startswith("//"):
        return RedirectResponse(back, status_code=303)
    return RedirectResponse("/credentials", status_code=303)


@app.post("/hosts/{host_id}/evidence")
async def host_add_evidence(
    host_id: int,
    files: list[UploadFile] = File(...),
    note: str = Form(""),
):
    if not repository.get_host(host_id):
        return RedirectResponse("/?msg=主机不存在", status_code=303)
    database.EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    saved, skipped = 0, []
    for f in files:
        name = Path(f.filename or "").name
        ext = Path(name).suffix.lower()
        if ext not in backup.IMAGE_EXTS:
            skipped.append(name or "未命名")
            continue
        raw = await f.read(MAX_EVIDENCE_SIZE + 1)
        if not raw:
            continue
        if len(raw) > MAX_EVIDENCE_SIZE:
            skipped.append(f"{name}(超过10MB)")
            continue
        # 以文件头判定真实类型：扩展名与浏览器上报的 Content-Type 都不可信
        kind = backup.detect_image(raw)
        if not kind:
            skipped.append(f"{name}(不是有效图片)")
            continue
        real_ext, mime = kind
        stored = f"{uuid.uuid4().hex}{real_ext}"
        (database.EVIDENCE_DIR / stored).write_bytes(raw)
        repository.add_evidence(
            host_id, stored, original_name=name, mime=mime,
            size=len(raw), note=note,
        )
        saved += 1
    msg = f"已保存 {saved} 张证据截图"
    if skipped:
        msg += f"，跳过 {len(skipped)} 个文件（仅支持 png / jpg / gif / webp / bmp，且不超过 10MB）："
        msg += "、".join(skipped)
    return RedirectResponse(f"/hosts/{host_id}?msg={quote(msg)}", status_code=303)


@app.get("/evidence/{ev_id}/file")
def evidence_file(ev_id: int):
    ev = repository.get_evidence(ev_id)
    if not ev:
        return RedirectResponse("/?msg=证据不存在", status_code=303)
    base = database.EVIDENCE_DIR.resolve()
    path = (database.EVIDENCE_DIR / ev["stored_name"]).resolve()
    if base not in path.parents or not path.is_file():
        return RedirectResponse("/?msg=证据文件缺失", status_code=303)
    return FileResponse(
        path,
        media_type=ev.get("mime") or "application/octet-stream",
        filename=ev.get("original_name") or path.name,
        content_disposition_type="inline",
        headers={"Cache-Control": "private, no-store", "Content-Security-Policy": "default-src 'none'; sandbox"},
    )


@app.post("/hosts/{host_id}/evidence/{ev_id}/delete")
def evidence_delete(host_id: int, ev_id: int):
    host_id = repository.delete_evidence(ev_id, host_id=host_id)
    if host_id:
        return RedirectResponse(f"/hosts/{host_id}?msg=已删除证据截图", status_code=303)
    return RedirectResponse("/?msg=证据不存在", status_code=303)


@app.get("/topology", response_class=HTMLResponse)
def topology(request: Request):
    hosts = _annotate_hosts(repository.list_hosts(), repository.ports_by_host())
    width, height = 960, 640
    cx, cy, rx, ry = width / 2, height / 2, 370, 240
    n = len(hosts)
    pos: dict[int, tuple[float, float]] = {}
    for i, h in enumerate(hosts):
        if n <= 1:
            x, y = cx, cy
        else:
            ang = -math.pi / 2 + i * (2 * math.pi / n)
            x, y = cx + rx * math.cos(ang), cy + ry * math.sin(ang)
        pos[h["id"]] = (round(x, 1), round(y, 1))
    edges = []
    for r in repository.all_relations():
        if r["source_id"] not in pos or r["target_id"] not in pos:
            continue
        x1, y1 = pos[r["source_id"]]
        x2, y2 = pos[r["target_id"]]
        dx, dy = x2 - x1, y2 - y1
        dist = math.hypot(dx, dy) or 1
        ux, uy = dx / dist, dy / dist
        sx, sy = x1 + ux * 28, y1 + uy * 28
        ex, ey = x2 - ux * 36, y2 - uy * 36
        if dist < 70:
            sx, sy, ex, ey = x1, y1, x2, y2
        edges.append({
            "id": r["id"], "sx": round(sx, 1), "sy": round(sy, 1),
            "ex": round(ex, 1), "ey": round(ey, 1),
            "mx": round((x1 + x2) / 2, 1), "my": round((y1 + y2) / 2 - 8, 1),
            "relation": r.get("relation") or "",
            "source_ip": r.get("source_ip") or "", "target_ip": r.get("target_ip") or "",
        })
    nodes = [
        {
            "id": h["id"], "ip": h["ip"], "hostname": h.get("hostname") or "",
            "x": pos[h["id"]][0], "y": pos[h["id"]][1],
            "risk": h.get("risk_level") or "none",
        }
        for h in hosts
    ]
    return _render(
        request, "topology.html", active="topology",
        nodes=nodes, edges=edges, width=width, height=height,
    )


@app.get("/import", response_class=HTMLResponse)
def import_page(request: Request, msg: str = ""):
    return _render(request, "import.html", active="import", msg=msg)


@app.post("/import")
async def import_scan(file: UploadFile = File(...)):
    raw = await file.read(MAX_IMPORT_SIZE + 1)
    if len(raw) > MAX_IMPORT_SIZE:
        return RedirectResponse("/import?msg=文件超过 50MB 上限，请拆分后导入", status_code=303)
    if backup.is_backup(raw):
        try:
            data = json.loads(raw.decode("utf-8-sig"))
        except Exception as exc:
            return RedirectResponse(f"/import?msg=备份文件解析失败：{exc}", status_code=303)
        info = backup.restore_backup(data)
        return RedirectResponse(
            f"/?msg=已恢复备份：主机 {info['hosts']} 台、端口 {info['ports']} 个、笔记 {info['notes']} 条、"
            f"关系 {info['relations']} 条、凭据 {info['credentials']} 条、证据 {info['evidence']} 张",
            status_code=303,
        )
    # 导入文件内容不可信：任何解析异常都转为可读提示，而不是 500
    try:
        fmt, hosts = parse_scan_file(file.filename or "", raw)
    except Exception as exc:
        return RedirectResponse(f"/import?msg=解析失败：{exc}", status_code=303)

    count = 0
    port_count = 0
    for h in hosts:
        host_id = repository.upsert_host(
            ip=h.ip, mac=h.mac, hostname=h.hostname, os=h.os,
        )
        repository.add_ports(host_id, [p.__dict__ for p in h.ports])
        for note in h.notes:
            repository.add_note(host_id, note, source="httpx")
        count += 1
        port_count += len(h.ports)
    return RedirectResponse(f"/?msg=已导入 {fmt}：{count} 台主机、{port_count} 个端口", status_code=303)


@app.get("/report", response_class=HTMLResponse)
def report_preview(request: Request):
    hosts, stats = _report_hosts()
    md = render_markdown(hosts, stats)
    return _render(request, "report.html", active="report", markdown=md)


@app.get("/report/download")
def report_download():
    hosts, stats = _report_hosts()
    md = render_markdown(hosts, stats)
    return PlainTextResponse(
        md,
        headers={"Content-Disposition": 'attachment; filename="lan-insight-report.md"'},
        media_type="text/markdown; charset=utf-8",
    )


def _csv_cell(value: object) -> object:
    """防 CSV 公式注入：扫描结果里的主机名 / 服务名等来自目标网络，

    若以 = + - @ 开头，Excel / WPS 打开时会当作公式执行。前置单引号使其按文本显示。
    """
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@app.get("/export/csv")
def export_csv():
    hosts = _annotate_hosts(repository.list_hosts(), repository.ports_by_host())
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["ip", "mac", "hostname", "os", "role_manual", "roles_inferred", "tags",
         "open_ports", "risk_level", "rule_hits", "description"]
    )
    for h in hosts:
        writer.writerow([
            _csv_cell(h["ip"]), _csv_cell(h.get("mac") or ""), _csv_cell(h.get("hostname") or ""),
            _csv_cell(h.get("os") or ""), _csv_cell(h.get("role") or ""),
            _csv_cell("、".join(h.get("roles") or [])), _csv_cell(",".join(h.get("tags") or [])),
            h.get("open_port_count", 0), rules_engine.RISK_LABELS.get(h["risk_level"], ""),
            _csv_cell(" | ".join(f.get("name", "") for f in h.get("findings") or [])),
            _csv_cell(h.get("description") or ""),
        ])
    # 加 BOM，Excel 打开中文不乱码
    data = ("\ufeff" + buf.getvalue()).encode("utf-8")
    return Response(
        content=data,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="lan-insight-assets.csv"'},
    )


@app.get("/export/json")
def export_json():
    hosts = _annotate_hosts(repository.list_hosts(), repository.ports_by_host())
    payload = backup.build_backup(hosts)
    return Response(
        content=json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="lan-insight-backup.json"'},
    )


@app.get("/compliance", response_class=HTMLResponse)
def compliance(request: Request):
    return _render(request, "compliance.html", active="compliance")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=False)
