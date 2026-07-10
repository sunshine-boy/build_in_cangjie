"""
cjc/runner.py - 测试、lint、覆盖率快捷入口
"""

import os
import sys
from .config import CJPM_CMD, CJFMT_CMD, CJLINT_CMD, CJCOV_CMD
from .utils import print_status, format_step
from .cmd import run_cmd


def cmd_test(args: list) -> None:
    """运行测试"""
    project_dir = args[0] if args else os.getcwd()
    print(format_step("运行测试"))
    result = run_cmd(f"{CJPM_CMD} test", cwd=project_dir, timeout=300)
    if result["success"]:
        print_status("测试通过", "OK")
    else:
        print_status("测试失败或有失败用例", "WARN")
        if result["stdout"]:
            print(result["stdout"][:500])
        if result["stderr"]:
            print(result["stderr"][:500])


def cmd_lint(args: list) -> None:
    """运行静态检查"""
    project_dir = args[0] if args else os.getcwd()
    print(format_step("静态代码检查"))
    
    print_status("运行 cjfmt 格式检查...", "STEP")
    fmt_result = run_cmd(f"{CJFMT_CMD} -d src/", cwd=project_dir)
    if fmt_result["success"] and not fmt_result.get("stdout"):
        print_status("格式正确", "OK")
    else:
        print_status("格式需要修复", "WARN")
    
    print_status("运行 cjlint...", "STEP")
    lint_result = run_cmd(f"{CJLINT_CMD} -f src/", cwd=project_dir)
    if lint_result["success"]:
        print_status("静态检查通过", "OK")
    else:
        print_status("静态检查发现问题", "WARN")
        if lint_result["stdout"]:
            print(lint_result["stdout"][:500])


def cmd_cov(args: list) -> None:
    """生成覆盖率报告"""
    project_dir = args[0] if args else os.getcwd()
    cov_dir = args[1] if len(args) > 1 else os.path.join(project_dir, "coverage")
    
    print(format_step("覆盖率报告"))
    result = run_cmd(f"{CJCOV_CMD} --html-details -o {cov_dir}", cwd=project_dir)
    if result["success"]:
        print_status(f"覆盖率报告: {cov_dir}", "OK")
    else:
        print_status("覆盖率生成失败", "WARN")
