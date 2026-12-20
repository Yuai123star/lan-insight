# lan-insight

> 本地优先的**内网情报归档与研判辅助工作台**。面向授权内网渗透、红队演练与靶场练习：导入 nmap / masscan / httpx 侦察结果，自动给出**攻击面研判提示与主机角色推断**，统一归档主机、端口、主机关系、凭据、证据截图与情报笔记，并汇总成带配图的 Markdown 报告。

⚠️ **合规优先**：本工具仅用于你已获得明确书面授权的目标网络，或隔离的靶场 / 实验环境。它**不包含**自动漏洞利用、密码爆破、自动横向移动等攻击功能；风险提示仅为人工核实的线索，不构成漏洞结论。详见 [合规与使用声明](#合规与使用声明)。

---

## 功能特性（v0.4）

### 情报归档

- **主机资产管理**：IP / MAC / 主机名 / 操作系统 / 角色 / 标签 / 备注，按 IP 去重合并。
- **端口与服务归档**：端口、协议、状态、服务名、产品与版本；主机详情页可**手动增删端口**。
- **情报时间线**：为每台主机追加研判笔记，标注来源与时间。
- **主机关系（横向链路）**：在主机详情页标注 A → B 的可访问 / 已登录 / 凭据复用 / 同域信任等关系，反向关系自动显示。
- **关系视图**：`/topology` 用 SVG 拓扑图展示所有主机节点（按风险等级着色）与关系箭头，点击节点直达主机详情。
- **凭据归档**：集中记录测试中发现的域 / 用户名 / 类型（明文密码、NTLM 哈希、其他哈希、SSH 私钥、票据、Token）/ 凭据值 / 来源 / 备注；列表中默认打码，可显示与一键复制。**仅存储与展示，不做任何登录验证或爆破**。
- **证据截图归档**：主机详情页一次上传多张截图（png / jpg / jpeg / gif / webp / bmp，单张 ≤ 10MB），带备注与图库预览，存入本地 `data/evidence/`；删除主机时同步清理文件。
- **多格式导入（自动识别）**：
  - nmap XML（`nmap -oX`）
  - nmap 文本（`nmap -oN`）
  - nmap grep（`nmap -oG`）
  - masscan JSON（`masscan -oJ`）
  - httpx JSON / JSONL（`httpx -json`）
  - lan-insight JSON 备份（恢复导入）
- **导出**：资产清单 CSV（带 BOM，Excel 直接打开不乱码）、完整 JSON 备份（含关系、凭据、证据截图 base64）；JSON 备份可通过导入页恢复，合并去重、幂等不重复。
- **界面主题**：暗夜黑 / 明亮白 / 护眼绿 / 深海蓝 四套配色一键切换，浏览器本地记忆。
- **纯本地存储**：SQLite + 本地证据目录，不自动上传任何远端服务。

### 攻击面研判

- **外置风险规则库**：`rules/risk_rules.yaml` 维护端口 / 服务 / 产品指纹到风险等级与研判提示的映射，覆盖 SMB、RDP、LDAP、Kerberos、MSSQL、MySQL、Redis、MongoDB、Elasticsearch、Docker API、JDWP、Telnet、VNC、NFS 等常见内网暴露面（30+ 条，持续补充）。
- **主机角色推断**：域控候选、Web 服务、数据库、文件共享、远程管理、邮件服务器、DNS 服务器、代理 / 隧道、容器宿主机候选。
- **风险看板与筛选**：高风险 / 中风险主机统计，按风险等级、推断角色、服务、标签、关键字组合筛选。
- **报告生成**：Markdown 研判报告，含风险分布概览、每台主机的攻击面研判表、主机关系、凭据记录（仅归档）、证据截图链接与端口明细。

## 技术栈

| 层 | 选型 |
| --- | --- |
| 后端 | Python 3.11 – 3.13 / FastAPI |
| 数据存储 | SQLite（标准库 `sqlite3`，无 ORM 依赖） |
| 规则库 | YAML（PyYAML 加载，改规则不用改代码） |
| 前端 | Jinja2 模板 + 原生 CSS（无构建步骤） |
| 解析 | `xml.etree.ElementTree` + 正则 + `json` |
| 测试 | pytest |

## 快速开始

```bash
# 1. 安装依赖
python -m pip install -r requirements.txt

# 2. 启动服务（默认 127.0.0.1:8000）
python -m app.main
```

浏览器访问 <http://127.0.0.1:8000>。

### 桌面窗口模式（推荐）

```bash
# 安装桌面窗口依赖（仅首次）
python -m pip install -r requirements-desktop.txt

# 以独立桌面窗口启动（不打开浏览器、没有地址栏、无黑色命令行窗口）
pythonw -m app.desktop
```

- Windows 用户也可以直接**双击项目根目录的 `start-desktop.bat`**；
- 桌面模式在后台线程启动本地服务（仅监听 `127.0.0.1`，自动挑选空闲端口 8765+，不冲突已占用的 8000），关闭窗口即自动退出；
- 使用系统自带的 Edge WebView2 渲染（Windows 10/11 默认已安装），无边框独立窗口，主题选择等本地存储持久保存于 `data/webview-storage/`；
- 若环境缺少 WebView2，可用 `python -m app.desktop --edge` 走 Edge/Chrome 的 `--app` 独立窗口模式；
- `python -m app.desktop --check` 只启动内置服务并自检，便于排查问题。

### 使用流程

1. **导入侦察结果**：上传 `examples/` 下的示例文件（`sample_scan.xml`、`sample_masscan.json`、`sample_httpx.jsonl`）或自己的扫描结果。
2. **查看风险研判**：总览页看高风险主机与命中规则；按风险 / 角色 / 服务筛选；点进主机详情看逐条研判提示。
3. **补充情报**：在主机详情页追加端口、主机关系、凭据记录、证据截图与研判笔记；在「关系视图」查看整体横向链路。
4. **生成报告**：在「研判报告」页预览，下载 Markdown，或导出资产 CSV / 备份 JSON；JSON 备份可在「导入 / 恢复」页恢复。

### 运行测试

```bash
python -m pip install -r requirements-dev.txt
pytest            # 34 条：解析器 / 规则引擎 / 数据层 / 备份恢复 / Web 路由与访问边界
ruff check .      # 静态检查
```

GitHub Actions 会在 Python 3.11 / 3.12 / 3.13 上自动执行 lint 与测试（`.github/workflows/ci.yml`）。

## 安全设计

这是一个处理凭据与证据的本地工具，因此默认按"最小暴露"处理：

| 风险 | 处理方式 |
| --- | --- |
| 其它网页向本机服务发起写请求（CSRF） | 中间件拒绝 `Origin` / `Sec-Fetch-Site` 为跨站的 POST 等写请求 |
| DNS 重绑定（恶意域名解析到 127.0.0.1） | 只接受 `Host` 为 `127.0.0.1` / `localhost` 的请求 |
| 伪装成图片的 HTML / SVG 被当作证据回显 | 按文件头（magic bytes）判定真实类型，不信扩展名与 Content-Type；证据响应附带 `nosniff` 与沙箱 CSP |
| 列表页源码泄露明文凭据 | 凭据值不随页面下发，点击「显示 / 复制」时才从 `/credentials/{id}/reveal` 按需读取，且 `Cache-Control: no-store` |
| CSV 公式注入（Excel 打开导出文件执行公式） | 以 `= + - @` 开头的单元格前置单引号 |
| 越权删除（用 A 主机路由删 B 主机的端口 / 关系 / 证据） | 删除操作校验资源归属 |
| 超大文件拖垮内存 | 导入上限 50MB，单张证据上限 10MB |

**已知边界**：凭据与证据在 SQLite 和 `data/evidence/` 中是**明文存储**，依赖操作系统的磁盘与账户保护；如需静态加密（主密码 + AES）或打包 exe，见路线图。

## 目录结构

```
lan-insight/
├── app/
│   ├── main.py            # FastAPI 入口与路由
│   ├── desktop.py         # 桌面客户端入口（pywebview / Edge 应用窗口）
│   ├── database.py        # SQLite 连接、建表与旧数据兼容
│   ├── repository.py      # 数据访问层（主机 / 端口 / 关系 / 凭据 / 证据）
│   ├── backup.py          # JSON 备份导出、识别与合并式恢复
│   ├── rules.py           # 攻击面规则引擎与角色推断
│   ├── parsers/
│   │   ├── models.py          # 统一 HostInfo / PortInfo
│   │   ├── nmap_xml.py        # nmap XML
│   │   ├── nmap_text.py       # nmap 文本 -oN
│   │   ├── nmap_grep.py       # nmap grep -oG
│   │   ├── masscan_json.py    # masscan JSON -oJ
│   │   ├── httpx_json.py      # httpx JSON / JSONL
│   │   └── detect.py          # 导入格式自动识别
│   ├── report/
│   │   └── markdown.py    # Markdown 报告渲染
│   ├── templates/         # Jinja2 页面
│   └── static/            # 样式表
├── rules/
│   └── risk_rules.yaml    # 外置风险规则库 + 角色推断规则
├── tests/
│   ├── test_nmap_parser.py
│   ├── test_parsers_extra.py
│   ├── test_rules.py
│   ├── test_repository.py
│   ├── test_backup.py
│   └── samples/nmap_sample.xml
├── examples/
│   ├── sample_scan.xml       # nmap XML 示例（3 台靶场主机）
│   ├── sample_masscan.json   # masscan JSON 示例
│   ├── sample_httpx.jsonl    # httpx JSONL 示例
│   └── sample_report.md      # 生成的报告示例
├── data/                   # 本地 SQLite 与 evidence/ 截图（已 gitignore，不入库）
├── start-desktop.bat       # Windows 双击启动桌面窗口
├── requirements.txt
├── requirements-desktop.txt # 桌面窗口可选依赖（pywebview）
├── requirements-dev.txt     # 测试与 lint 依赖
├── pyproject.toml           # ruff / pytest 配置
├── .github/workflows/ci.yml # GitHub Actions：多版本 Python lint + 测试
├── LICENSE
└── README.md
```

## 规则库说明

`rules/risk_rules.yaml` 分两部分：

```yaml
risk_rules:
  - id: redis
    name: Redis 缓存
    risk: high            # high / medium / low / info
    any_ports: [6379]
    any_services: [redis]
    hint: 重点关注未授权访问与弱口令；未授权时可能写入公钥或计划任务。

roles:
  - name: 域控候选
    any_ports: [88, 389, 636]
    any_services: [kerberos-sec, ldap]
```

- 命中条件：`any_ports` / `any_services` / `any_products` 任一匹配；只对 `open` 状态端口生效。
- 新增指纹直接往 YAML 里追加一条即可，无需改代码，重启服务生效。

## 数据模型

- **hosts**：`ip`（唯一）、`mac`、`hostname`、`os`、`role`、`description`、`tags`、时间戳。
- **ports**：归属主机，`port`、`protocol`、`service`、`product`、`version`、`state`，`(host_id, port, protocol)` 唯一。
- **notes**：归属主机，`content`、`source`、`created_at`。
- **relations**：`source_id` → `target_id`，`relation`（关系类型）、`note`、`created_at`。
- **credentials**：可关联主机（`host_id` 可为空），`domain`、`username`、`secret_type`、`secret_value`、`source`、`note`、`created_at`。
- **evidence**：归属主机，`stored_name`（`data/evidence/` 下随机文件名）、`original_name`、`mime`、`size`、`note`、`created_at`。

## 路线图（后续迭代）

- [x] nmap XML 导入、主机/端口/笔记归档、Markdown 报告（v0.1）
- [x] 攻击面风险规则库、角色推断、多格式导入、风险看板与组合筛选（v0.2）
- [x] 主题切换、手动增删端口、主机关系标注、CSV / JSON 导出（v0.3）
- [x] 凭据归档、证据截图归档与报告引用、关系视图、JSON 备份恢复导入（v0.4）
- [x] 桌面窗口模式（pywebview + Edge WebView2，`start-desktop.bat` 一键启动）
- [ ] 打包单文件 exe（PyInstaller）
- [ ] 可选 CLI 模式
- [ ] 凭据库搜索 / 按类型统计；证据截图全站检索
- [ ] 凭据与证据静态加密（主密码 + AES-GCM）

## 合规与使用声明

1. 本项目是**情报归档与研判辅助**工具，不提供、不内置任何入侵利用代码。
2. 仅可在拥有明确授权的目标系统，或隔离靶场、CTF、本地实验环境中使用。
3. 对未授权网络进行探测、枚举、访问可能违反《网络安全法》等法律法规，使用者须自行承担相应责任。
4. 本地数据库可能包含敏感信息，请勿随意外传；入库前确认不含未经允许留存的凭证或他人数据。

## License

[MIT](LICENSE)