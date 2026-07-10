"""Step 7: cjcov 覆盖率"""

import os

from ..driver import step
from ..config import CJCOV_CMD
from ..utils import print_status
from ..cmd import run_cmd
from ..auto_learn import record_step_error


@step("Step7")
def _step7_cov(ctx):
    """Step 7: cjcov 覆盖率"""
    build_dir = ctx["src_dir"] or ctx["ver_path"]
    reports_dir = os.path.join(ctx["ver_path"], "reports")
    print_status("生成覆盖率报告...", "STEP")
    cov_result = run_cmd(f"{CJCOV_CMD} --html-details -o {reports_dir}/coverage", cwd=build_dir)
    if cov_result["success"]:
        print_status(f"覆盖率报告已生成: {reports_dir}/coverage", "OK")
    else:
        print_status("覆盖率报告生成失败（可能无测试）", "WARN")
        record_step_error("Step7", cov_result.get("stderr", "")[:300],
                         ctx["project_id"], ctx["version"],
                         {"exit_code": cov_result["returncode"]})
