"""Step 6: cjfmt + cjlint 检查"""

from ..driver import step
from ..config import CJFMT_CMD, CJLINT_CMD
from ..utils import print_status
from ..cmd import run_cmd
from ..auto_learn import record_step_error


@step("Step6")
def _step6_lint(ctx):
    """Step 6: cjfmt + cjlint"""
    build_dir = ctx["src_dir"] or ctx["ver_path"]
    print_status("运行代码格式化检查...", "STEP")
    fmt_result = run_cmd(f"{CJFMT_CMD} -d src/", cwd=build_dir)
    if fmt_result["success"] and not fmt_result.get("stdout"):
        print_status("代码格式正确", "OK")
    else:
        print_status("代码格式需要修复，运行 cjfmt 自动格式化", "WARN")
        run_cmd(f"{CJFMT_CMD} src/", cwd=build_dir)

    print_status("运行静态代码检查...", "STEP")
    lint_result = run_cmd(f"{CJLINT_CMD} -f src/", cwd=build_dir)
    if lint_result["success"]:
        print_status("静态检查通过", "OK")
    else:
        print_status("静态检查发现问题:", "WARN")
        if lint_result["stdout"]:
            print(f"     {lint_result['stdout'][:300]}")
        record_step_error("Step6", lint_result.get("stdout", "")[:300],
                         ctx["project_id"], ctx["version"],
                         {"exit_code": lint_result["returncode"]})
