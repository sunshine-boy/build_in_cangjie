"""Step 2.5: 预构建风险扫描"""

import sys

from ..driver import step
from ..utils import print_status, print_handoff


@step("Step2.5")
def _step25_prescan(ctx):
    """Step 2.5: 预构建风险扫描"""
    from ..pre_scan import run_pre_scan
    project_id = ctx["project_id"]
    version = ctx["version"]
    scan_result = run_pre_scan(project_id, version, ctx["ver_path"], ctx["manifest"], ctx["src_dir"])

    errors = [r for r in scan_result if r["severity"] == "error"]
    warnings = [r for r in scan_result if r["severity"] == "warning"]

    if warnings:
        for w in warnings:
            print_status(f"{w['rule']}: {w['message']}", "WARN")
    if errors:
        for e in errors:
            print_status(f"{e['rule']}: {e['message']}", "ERROR")
        print_handoff(project_id, version, "Step2.5",
                     f"预扫描发现 {len(errors)} 个严重问题", deps=[e["rule"] for e in errors])
        sys.exit(1)
    if not warnings and not errors:
        print_status("预扫描通过，无风险发现", "OK")
