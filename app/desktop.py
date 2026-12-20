"""lan-insight 桌面客户端入口（pywebview + Edge WebView2 原生窗口）。

用法：
    python -m app.desktop              # 原生桌面窗口（推荐）
    python -m app.desktop --edge       # 使用 Edge / Chrome 无边框应用窗口
    python -m app.desktop --check      # 只启动内置服务并自检，不开窗口
    python -m app.desktop --port 8765  # 指定内置服务端口

说明：桌面模式会在后台线程启动本地服务（仅监听 127.0.0.1，自动挑选空闲端口，
不会和已手动启动的 8000 端口冲突），关闭窗口即自动退出服务。
"""
from __future__ import annotations

import argparse
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

import uvicorn

from .main import app as fastapi_app

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
APP_TITLE = "lan-insight · 内网情报研判工作台"


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _pick_port(preferred: int = 8765) -> int:
    if preferred and _port_free(preferred):
        return preferred
    for p in range(8765, 8865):
        if _port_free(p):
            return p
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerThread(threading.Thread):
    def __init__(self, port: int):
        super().__init__(daemon=True)
        self.port = port
        self.server = uvicorn.Server(
            uvicorn.Config(
                fastapi_app, host="127.0.0.1", port=port,
                log_level="warning", access_log=False,
            )
        )

    def run(self) -> None:
        self.server.run()


def _wait_ready(url: str, timeout: float = 20.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.15)
    return False


def _resolve_icon() -> str | None:
    ico = BASE_DIR / "app" / "static" / "favicon.ico"
    return str(ico) if ico.is_file() else None


def _start_edge_app(url: str) -> bool:
    """用 Edge / Chrome 的 --app 模式打开无地址栏独立窗口（备选方案）。"""
    candidates = [
        os.path.join(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
                     r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"),
                     r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Microsoft\Edge\Application\msedge.exe"),
        os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"),
                     r"Google\Chrome\Application\chrome.exe"),
    ]
    profile = DATA_DIR / "desktop-profile"
    profile.mkdir(parents=True, exist_ok=True)
    for exe in candidates:
        if exe and Path(exe).is_file():
            args = [
                exe, f"--app={url}", f"--user-data-dir={profile}",
                "--window-size=1360,880", "--no-first-run",
                "--no-default-browser-check", "--disable-features=Translate",
            ]
            try:
                proc = subprocess.Popen(args)
                proc.wait()
                return True
            except OSError:
                continue
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="lan-insight 桌面客户端")
    parser.add_argument("--port", type=int, default=0, help="内置服务端口（默认自动选择空闲端口）")
    parser.add_argument("--edge", action="store_true", help="使用 Edge/Chrome 无边框应用窗口模式")
    parser.add_argument("--check", action="store_true", help="只启动内置服务并自检，不开窗口")
    args = parser.parse_args(argv)

    port = args.port or _pick_port()
    server = ServerThread(port)
    server.start()
    url = f"http://127.0.0.1:{port}/"
    if not _wait_ready(url):
        print("内置服务启动失败", file=sys.stderr)
        return 1
    if args.check:
        print(f"desktop server ok: {url}")
        return 0

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not args.edge:
        try:
            import webview

            storage = DATA_DIR / "webview-storage"
            storage.mkdir(parents=True, exist_ok=True)
            webview.create_window(
                APP_TITLE, url, width=1360, height=880, min_size=(1024, 660),
                background_color="#0f1419", text_select=True,
            )
            webview.start(
                gui="edgechromium", private_mode=False,
                storage_path=str(storage), icon=_resolve_icon(), debug=False,
            )
            return 0
        except Exception as exc:
            print(f"pywebview 启动失败，改用 Edge 应用窗口：{exc}", file=sys.stderr)

    if _start_edge_app(url):
        return 0

    webbrowser.open(url)
    print(f"已在浏览器打开 {url}，关闭本窗口即退出服务。")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
