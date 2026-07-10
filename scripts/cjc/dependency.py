"""
cjc/dependency.py - 依赖管理与解析
"""

import os
import sys
from .utils import print_status, format_step
from .cmd import run_cmd


def cmd_resolve_deps(args: list) -> None:
    """解析依赖
    
    用法:
      cjc-run.py resolve-deps <project>           查看依赖
      cjc-run.py resolve-deps --install <project>  安装缺失依赖
    """
    install_mode = False
    
    if args and args[0] == "--install":
        install_mode = True
        args = args[1:]
    
    if not args:
        print("用法: cjc-run.py resolve-deps [--install] <project>")
        sys.exit(1)
    
    project_dir = args[0]
    
    print(format_step("依赖解析"))
    
    # 查找 cjpm.toml
    cjpm_toml = os.path.join(project_dir, "cjpm.toml")
    if not os.path.exists(cjpm_toml):
        print_status("未找到 cjpm.toml", "WARN")
        return
    
    print_status("检查依赖状态...", "STEP")
    result = run_cmd("cjpm check", cwd=project_dir)
    
    if result["success"]:
        print_status("所有依赖已满足", "OK")
        return
    
    print_status("依赖未完全解析", "WARN")
    
    if install_mode:
        print_status("尝试安装缺失依赖...", "STEP")
        result2 = run_cmd("cjpm update", cwd=project_dir)
        if result2["success"]:
            print_status("依赖安装完成", "OK")
        else:
            print_status("依赖安装失败，请手动检查 cjpm.toml", "ERROR")
            if result2["stderr"]:
                print(result2["stderr"][:500])
    else:
        # 显示依赖树
        tree_result = run_cmd("cjpm tree", cwd=project_dir)
        if tree_result["success"]:
            print(tree_result["stdout"])
        print("  使用 --install 参数自动安装缺失依赖")
