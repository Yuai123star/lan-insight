@echo off
rem 双击启动 lan-insight 桌面窗口（不弹出黑色命令行窗口）
cd /d "%~dp0"
where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw -m app.desktop
) else (
    echo 未在 PATH 中找到 pythonw，尝试使用 python ...
    python -m app.desktop
)