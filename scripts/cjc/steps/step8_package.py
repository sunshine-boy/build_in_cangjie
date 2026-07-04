"""Step 8: 打包归档 (Strip + SHA256 + RPATH + SBOM)"""

import sys

from ..driver import step
from ..utils import print_status, print_handoff


@step("Step8")
def _step8_package(ctx):
    """Step 8: 打包归档 (Enhanced v2: Strip + SHA256 + RPATH)"""
    from ..package_builder import build_package
    result = build_package(ctx["project_id"], ctx["version"], ctx["ver_path"],
                          ctx["manifest"], ctx["src_dir"])
    if result is None:
        print_handoff(ctx["project_id"], ctx["version"], "Step8", "打包失败")
        sys.exit(1)
    ctx["manifest"]["build_config"]["package"] = result
