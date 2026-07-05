"""Step 9: 部署验证"""

import os
import tempfile
import tarfile

from ..driver import step
from ..utils import print_status
from ..security import _safe_extractall


@step("Step9")
def _step9_verify(ctx):
    """Step 9: 部署验证"""
    print_status("部署验证...", "STEP")
    packaging_dir = os.path.join(ctx["ver_path"], "packaging")

    if not os.path.exists(packaging_dir):
        print_status("未找到打包目录", "WARN")
        return

    archives = [f for f in os.listdir(packaging_dir) if f.endswith(".tar.gz")]
    if not archives:
        print_status("未找到打包产物，请检查 Step 8", "WARN")
        return

    tarball = os.path.join(packaging_dir, archives[0])
    print_status(f"打包产物: {archives[0]} ({os.path.getsize(tarball):,} bytes)", "INFO")

    # 解压验证
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            with tarfile.open(tarball, 'r:gz') as tar:
                _safe_extractall(tar, tmpdir)
            extracted = os.listdir(tmpdir)
            print_status(f"解压成功: {len(extracted)} 个文件/目录", "OK")
            for root, dirs, files in os.walk(tmpdir):
                for f in files:
                    if f.endswith(('.dylib', '.so', '.dll')):
                        continue
                    fpath = os.path.join(root, f)
                    if os.access(fpath, os.X_OK) and not os.path.islink(fpath):
                        print_status(f"可执行文件: {f}", "INFO")
    except (OSError, ValueError) as e:
        print_status(f"解压验证失败: {e}", "WARN")
