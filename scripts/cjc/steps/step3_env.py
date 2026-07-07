"""Step 3: 环境配置"""

import os
import sys

from ..driver import step
from ..config import CJPM_CMD
from ..utils import print_status
from ..io_helpers import save_yaml


@step("Step3")
def _step3_env(ctx):
    """Step 3: 环境配置"""
    print_status("配置构建环境...", "STEP")
    platform = sys.platform
    print_status(f"检测平台: {platform}", "INFO")

    env_hints = []
    if platform == "darwin":
        env_hints.append("macOS: 如遇到 stdx dylib 问题请执行:")
        env_hints.append("  sudo xattr -rd com.apple.quarantine /path/to/stdx/dylib")
    elif platform == "win32":
        env_hints.append("Windows: 确保仓颉工具链在 PATH 中")
        env_hints.append("Windows: 避免路径过长")
    for h in env_hints:
        print(f"     {h}")

    ctx["manifest"]["build_config"]["platform"] = platform
    save_yaml(os.path.join(ctx["ver_path"], "manifest.yaml"), ctx["manifest"])
    print_status("环境配置完成", "OK")
