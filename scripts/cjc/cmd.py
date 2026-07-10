"""cjc/cmd.py — 命令执行工具 (O2 拆分自 utils.py)

承载 subprocess 命令执行 + 工具检测函数。
仅依赖 os/shlex/subprocess/shutil, 是叶模块。

O2 优化: 从 utils.py 拆出命令执行职责域。
utils.py re-export 保持向后兼容。
"""

import os
import shlex
import shutil
import subprocess


def run_cmd(cmd: str, cwd=None, timeout=None, capture=True) -> None:
    """执行命令并返回结果 (无 shell=True, 使用 shlex.split 防注入)"""
    try:
        result = subprocess.run(
            shlex.split(cmd) if isinstance(cmd, str) else cmd,
            cwd=cwd,
            capture_output=capture,
            text=True,
            timeout=timeout,
        )
        return {
            "success": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": result.stdout.strip() if capture else "",
            "stderr": result.stderr.strip() if capture else "",
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"命令超时: {cmd}",
        }
    except (OSError, subprocess.SubprocessError, TimeoutError) as e:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
        }


def check_tool(tool_name):
    """检查工具是否可用 (零依赖跨平台, 不走 shell 拼接)

    用 shutil.which 替代旧的 `which X || where X` 字符串拼接:
      - 跨平台 (Windows/macOS/Linux 统一行为)
      - 不启动子 shell, 避免命令注入面
      - 返回 path 字符串或 None
    """
    return shutil.which(tool_name) is not None
