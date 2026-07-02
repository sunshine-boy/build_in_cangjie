"""
cjc/installer.py - 预编译包安装
"""

import os
import sys
from .utils import print_status, format_step


def cmd_install(args):
    """安装预编译包
    
    用法: cjc-run.py install <package_name> [version]
    """
    if not args:
        print("用法: cjc-run.py install <package_name> [version]")
        sys.exit(1)
    
    package = args[0]
    version = args[1] if len(args) > 1 else "latest"
    
    # cj-pkgs 为同级目录
    cj_pkgs_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "..", "cj-pkgs")
    install_script = os.path.join(cj_pkgs_dir, "install.sh")
    
    print(format_step("安装预编译包"))
    
    if os.path.exists(install_script):
        print_status(f"从 cj-pkgs 安装: {package} v{version}", "STEP")
        if sys.platform == "win32":
            ps1_script = os.path.join(cj_pkgs_dir, "install.ps1")
            print(f"  powershell -File {ps1_script} {package} {version}")
        else:
            print(f"  sh {install_script} {package} {version}")
    else:
        print_status(f"未找到 cj-pkgs 仓库（应该是同级目录）", "WARN")
        print(f"  请确保目录结构为:")
        print(f"    workspace/")
        print(f"      ├── build_in_cangjie/")
        print(f"      └── cj-pkgs/")