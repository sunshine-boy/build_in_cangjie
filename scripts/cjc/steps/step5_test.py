"""Step 5: cjpm test 测试"""

from ..driver import step
from ..config import CJPM_CMD
from ..utils import print_status
from ..cmd import run_cmd
from ..auto_learn import record_step_error


@step("Step5")
def _step5_test(ctx):
    """Step 5: cjpm test"""
    build_dir = ctx["src_dir"] or ctx["ver_path"]
    print_status(f"执行 cjpm test... (目录: {build_dir})", "STEP")
    result = run_cmd(f"{CJPM_CMD} test", cwd=build_dir, timeout=300)
    if result["success"]:
        print_status("测试通过", "OK")
    elif "no test" in (result["stdout"] + result["stderr"]).lower():
        print_status("项目无测试用例，跳过", "WARN")
    else:
        print_status("部分测试失败", "WARN")
        error_msg = result["stderr"][:500] if result["stderr"] else result["stdout"][:500]
        print(f"     {error_msg}")
        record_step_error("Step5", error_msg, ctx["project_id"], ctx["version"],
                         {"exit_code": result["returncode"]})
