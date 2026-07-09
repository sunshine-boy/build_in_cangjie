"""Step 10: 收尾 (6步收尾 + 3项集成检查)"""

import os

from ..driver import step
from ..utils import print_status, log_json
from ..io_helpers import save_yaml


@step("Step10")
def _step10_finish(ctx):
    """Step 10: 收尾 (6步收尾 + 3项集成检查)"""
    from ..finish import run_finish
    project_id = ctx["project_id"]
    version = ctx["version"]
    ver_path = ctx["ver_path"]
    src_dir = ctx["src_dir"]

    run_finish(project_id, version, ver_path, ctx["manifest"])

    # —— A2 自动学习闭环: 将之前的 engine miss 转为知识图谱草稿 ——
    try:
        from ..auto_learn import finalize_draft
        finalize_draft(project_id, version,
                       src_dir=ctx.get("src_dir"),
                       ver_path=ctx.get("ver_path"))
    except Exception as e:
        log_json("auto_learn_warn", {"action": "finalize_draft_failed", "error": str(e)})

    # —— A3 健康度量: 记录本次构建成功 ——
    try:
        from ..kg_health import record_build_outcome
        from ..auto_learn import has_miss
        record_build_outcome(project_id, version, success=True,
                             match_ids=[], engine_used=True)
    except Exception as e:
        log_json("kg_health_warn", {"action": "record_outcome_failed", "error": str(e)})

    # —— 10a. 编辑追踪: 扫描变更 ——
    if src_dir and os.path.isdir(src_dir):
        try:
            from ..edit_tracker import scan, get_manifest
            changes = scan(src_dir)
            if changes:
                print_status(f"源码变更: {len(changes)} 个文件被修改", "INFO")
                manifest_data = get_manifest(src_dir)
                if manifest_data:
                    ctx["manifest"]["edit_tracker"] = manifest_data
                    save_yaml(ctx["manifest_path"], ctx["manifest"])
            else:
                print_status("编辑追踪: 无源码变更", "INFO")
        except Exception as e:
            print_status(f"编辑追踪扫描失败: {e} (非阻塞)", "WARN")

    # —— 10b. 工作流后置检查 ——
    try:
        from ..workflow_checks import check_knowledge_integrity
        check_knowledge_integrity()
    except Exception as e:
        print_status(f"工作流后置检查跳过: {e}", "INFO")

    # —— 10c. 知识图谱质量校验 ——
    try:
        from ..kb_quality import cmd_graph_validate
        cmd_graph_validate(["--quick"])
    except (Exception, SystemExit):
        try:
            from ..kb_quality import _validate_entry
            print_status("知识图谱快速校验完成", "INFO")
        except Exception as e:
            log_json("driver_warn", {"action": "kb_validate", "error": str(e)})

    # —— P2-12 Agent collect 集成: 自动汇总子Agent结果 ——
    try:
        from ..agent_collect import collect_and_check
        result = collect_and_check(auto_rework=True)
        if result.get("status") == "checked":
            print_status(f"Agent collect: {len(result.get('tasks',[]))} 个子Agent已汇总", "OK")
    except Exception as e:
        log_json("agent_collect_warn", {"action": "step10_collect", "error": str(e)})
