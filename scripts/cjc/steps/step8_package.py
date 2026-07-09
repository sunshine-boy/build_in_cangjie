"""Step 8: 打包归档 (Strip + SHA256 + RPATH + SBOM + 自动推送到 cj-pkgs)"""

import os
import sys
import shutil

from ..driver import step
from ..utils import print_status, print_handoff
from ..config import CJ_PKGS_DIR, CJ_PKGS_AUTO_PUSH, CJ_PKGS_GIT_PUSH


def _copy_to_cj_pkgs(pkg_result):
    """将打包产物自动复制到 cj-pkgs/packages/"""
    if not CJ_PKGS_AUTO_PUSH:
        print_status("cj-pkgs 自动复制已关闭 (CJC_CJ_PKGS_AUTO_PUSH=0)", "INFO")
        return
    if not pkg_result or pkg_result.get("status") == "skipped":
        return

    tarball = pkg_result.get("path", "")
    sha_file = tarball + ".sha256" if tarball else ""

    if not tarball or not os.path.exists(tarball):
        print_status("打包产物不存在，跳过推送", "WARN")
        return

    try:
        os.makedirs(CJ_PKGS_DIR, exist_ok=True)
        dst = os.path.join(CJ_PKGS_DIR, os.path.basename(tarball))
        shutil.copy2(tarball, dst)
        print_status(f"已复制到 cj-pkgs: {dst}", "OK")

        if os.path.exists(sha_file):
            dst_sha = os.path.join(CJ_PKGS_DIR, os.path.basename(sha_file))
            shutil.copy2(sha_file, dst_sha)
            print_status(f"已复制 SHA256: {dst_sha}", "OK")

        # 自动 git commit/push
        if CJ_PKGS_GIT_PUSH > 0:
            from ..cj_pkgs_cli import _git_push_to_cj_pkgs
            do_push = CJ_PKGS_GIT_PUSH >= 2
            _git_push_to_cj_pkgs(do_push=do_push)

    except OSError as e:
        print_status(f"复制到 cj-pkgs 失败: {e}", "WARN")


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

    # 自动推送到 cj-pkgs
    _copy_to_cj_pkgs(result)
