#!/usr/bin/env python3
"""
live_server_service.py — live_server 自启动模板生成器 (P2-14)

将实时监控服务注册为系统守护进程 (systemd / launchd)。

用法:
  cjc-run.py serve --install        安装为系统服务
  cjc-run.py serve --uninstall      卸载系统服务
  cjc-run.py serve --status         查看服务状态
"""

import os
import sys
import platform

from .config import PROJECT_ROOT
from .utils import print_status, format_step
from .io_helpers import save_text


_SYSTEMD_SERVICE = """[Unit]
Description=build_in_cangjie 实时构建监控服务
After=network.target

[Service]
Type=simple
ExecStart={python} -m cjc.live_server --port={port} --poll={poll}
WorkingDirectory={project_root}
Restart=always
RestartSec=5
User={user}

[Install]
WantedBy=multi-user.target
"""

_LAUNCHD_PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.atomcode.build-in-cangjie.live-server</string>
    <key>ProgramArguments</key>
    <array>
        <string>{python}</string>
        <string>-m</string>
        <string>cjc.live_server</string>
        <string>--port={port}</string>
        <string>--poll={poll}</string>
    </array>
    <key>WorkingDirectory</key>
    <string>{project_root}</string>
    <key>KeepAlive</key>
    <true/>
    <key>RunAtLoad</key>
    <true/>
    <key>StandardOutPath</key>
    <string>/tmp/build_in_cangjie_live_server.log</string>
    <key>StandardErrorPath</key>
    <string>/tmp/build_in_cangjie_live_server.err</string>
</dict>
</plist>
"""


def _detect_init_system():
    """检测系统使用的初始化系统"""
    system = platform.system()
    if system == "Darwin":
        return "launchd"
    elif system == "Linux":
        if os.path.exists("/run/systemd/system"):
            return "systemd"
        return "sysvinit"
    return "unknown"


def _get_service_path(init_system):
    """获取服务配置文件路径"""
    user = os.environ.get("USER", "root")
    if init_system == "systemd":
        if os.geteuid() == 0:
            return "/etc/systemd/system/build-in-cangjie-live-server.service"
        return os.path.expanduser(f"~/.config/systemd/user/build-in-cangjie-live-server.service")
    elif init_system == "launchd":
        return os.path.expanduser(f"~/Library/LaunchAgents/com.atomcode.build-in-cangjie.live-server.plist")
    return None


def _install_service(port=8765, poll=5):
    """安装为系统服务"""
    init_system = _detect_init_system()
    svc_path = _get_service_path(init_system)

    if not svc_path:
        print_status(f"不支持的系统: {platform.system()}", "ERROR")
        return False

    python = sys.executable
    project_root = PROJECT_ROOT
    user = os.environ.get("USER", "root")

    print(format_step(f"安装 live_server 服务 ({init_system})"))
    print(f"  服务路径: {svc_path}")
    print(f"  Python:   {python}")
    print(f"  端口:     {port}")
    print(f"  轮询:     {poll}s")

    if init_system == "systemd":
        content = _SYSTEMD_SERVICE.format(
            python=python, port=port, poll=poll,
            project_root=project_root, user=user,
        )
    elif init_system == "launchd":
        content = _LAUNCHD_PLIST.format(
            python=python, port=port, poll=poll,
            project_root=project_root,
        )
    else:
        print_status(f"不支持的初始化系统: {init_system}", "ERROR")
        return False

    try:
        os.makedirs(os.path.dirname(svc_path), exist_ok=True)
        save_text(svc_path, content)
        os.chmod(svc_path, 0o644)
        print_status(f"服务配置文件已创建: {svc_path}", "OK")
    except OSError as e:
        print_status(f"创建服务文件失败: {e}", "ERROR")
        return False

    # 启动服务
    print_status("正在启动服务...", "STEP")
    if init_system == "systemd":
        os.system(f"systemctl --user daemon-reload 2>/dev/null || true")
        os.system(f"systemctl --user enable build-in-cangjie-live-server.service 2>/dev/null || true")
        os.system(f"systemctl --user start build-in-cangjie-live-server.service 2>/dev/null || true")
        print_status("请在需要时运行: systemctl --user start build-in-cangjie-live-server", "INFO")
    elif init_system == "launchd":
        os.system(f"launchctl load {svc_path} 2>/dev/null || true")
        print_status("launchctl load 完成", "OK")

    return True


def _uninstall_service():
    """卸载系统服务"""
    init_system = _detect_init_system()
    svc_path = _get_service_path(init_system)

    if not svc_path or not os.path.exists(svc_path):
        print_status("服务未安装", "INFO")
        return True

    print(format_step(f"卸载 live_server 服务 ({init_system})"))

    if init_system == "systemd":
        os.system(f"systemctl --user stop build-in-cangjie-live-server.service 2>/dev/null || true")
        os.system(f"systemctl --user disable build-in-cangjie-live-server.service 2>/dev/null || true")
    elif init_system == "launchd":
        os.system(f"launchctl unload {svc_path} 2>/dev/null || true")

    try:
        os.remove(svc_path)
        print_status(f"已删除: {svc_path}", "OK")
    except OSError as e:
        print_status(f"删除失败: {e}", "WARN")

    return True


def _service_status():
    """查看服务状态"""
    init_system = _detect_init_system()
    svc_path = _get_service_path(init_system)

    print(format_step("live_server 服务状态"))

    print(f"  系统:       {platform.system()} ({init_system})")
    print(f"  服务文件:   {svc_path or 'N/A'}")
    print(f"  文件存在:   {'✅' if svc_path and os.path.exists(svc_path) else '❌'}")

    if init_system == "systemd":
        r = os.system(f"systemctl --user is-active build-in-cangjie-live-server.service 2>/dev/null")
        print(f"  运行状态:   {'✅ 运行中' if r == 0 else '❌ 未运行'}")
        os.system(f"systemctl --user status build-in-cangjie-live-server.service 2>/dev/null | head -10 || true")
    elif init_system == "launchd":
        r = os.system(f"launchctl list | grep atomcode.build-in-cangjie 2>/dev/null || echo '未加载'")
    else:
        print("  手动启动: python3 -m cjc.live_server --port=8765")

    return True


def ensure_serve_cmd_enhanced(args: list) -> None:
    """增强 serve 命令: 支持 --install/--uninstall/--status"""
    if not args:
        print("用法: cjc-run.py serve [--port=8765] [--poll=5]")
        print("       cjc-run.py serve --install [--port=8765]   安装为系统服务")
        print("       cjc-run.py serve --uninstall               卸载系统服务")
        print("       cjc-run.py serve --status                  查看服务状态")
        return

    # 提取安装/卸载/状态标志
    install = "--install" in args
    uninstall = "--uninstall" in args
    show_status = "--status" in args

    port = 8765
    poll = 5
    for a in args:
        if a.startswith("--port="):
            port = int(a.split("=", 1)[1])
        elif a.startswith("--poll="):
            poll = int(a.split("=", 1)[1])

    if install:
        _install_service(port=port, poll=poll)
    elif uninstall:
        _uninstall_service()
    elif show_status:
        _service_status()
