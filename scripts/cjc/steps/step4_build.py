"""Step 4: cjpm build 编译"""

import os
import sys

from ..driver import step
from ..config import CJPM_CMD
from ..utils import print_status, print_handoff, log_json
from ..cmd import run_cmd


@step("Step4")
def _step4_build(ctx):
    """Step 4: cjpm build 编译"""
    build_dir = ctx["src_dir"] or ctx["ver_path"]
    if not os.path.exists(os.path.join(build_dir, "cjpm.toml")) and os.path.isdir(build_dir):
        for root, dirs, files in os.walk(build_dir):
            if "cjpm.toml" in files:
                build_dir = root
                break
    print_status(f"执行 cjpm build... (目录: {build_dir})", "STEP")

    project_id = ctx["project_id"]
    version = ctx["version"]
    try:
        from ..skills_manager import inject_skills_to_project
        inject_skills_to_project(project_id, version, step_name="Step4")
    except Exception as e:
        print_status(f"skills_manager 注入失败 (不影响构建): {e}", "WARN")

    # cjpm 1.0.5 的 build 子命令不支持 --clean flag (clean 是独立子命令)
    # 用 cjpm clean && cjpm build 实现干净构建
    clean_result = run_cmd(f"{CJPM_CMD} clean", cwd=build_dir, timeout=60)
    result = run_cmd(f"{CJPM_CMD} build", cwd=build_dir, timeout=300)

    if result["success"]:
        print_status("编译成功", "OK")
    else:
        error_msg = result["stderr"] or result["stdout"]
        print_status("编译失败", "ERROR")
        from ..engine_core import match_error_v2
        matches = match_error_v2(error_msg, enable_rag=True)
        match_ids = [m["id"] for m in matches if m.get("id")]
        # 记录本次构建失败 (已使用 engine)
        try:
            from ..kg_health import record_build_outcome
            record_build_outcome(project_id, version, success=False,
                                 match_ids=match_ids, engine_used=True)
        except Exception as e:
            log_json("driver_warn", {"action": "record_build_outcome", "project": project_id, "error": str(e)})
        if matches:
            print(f"\n  📚 知识图谱匹配结果:")
            for m in matches[:3]:
                icon = {"high": "🟢", "medium": "🟡", "low": "⚪"}.get(m.get("confidence", ""), "⚪")
                rag_tag = " [RAG]" if m.get("rag_source") else ""
                print(f"     {icon} {m['id']} — {m['title']}{rag_tag}")
                print(f"     → {m.get('solution', m.get('root_cause', ''))[:150]}")
        else:
            print_status("知识图谱未匹配到结果，可尝试 cjc-run.py corpus search 搜索官方文档", "INFO")
        # A2 自动学习闭环: 无 high/medium 置信度匹配时记录 miss 供后续沉淀
        # (低置信度 low 通用条目对用户无实际帮助, 应触发 miss 记录)
        has_confident_match = any(m.get("confidence") in ("high", "medium") for m in matches)
        if not has_confident_match:
            try:
                from ..auto_learn import record_miss
                record_miss(error_msg, project_id, version,
                            src_dir=ctx.get("src_dir"),
                            ver_path=ctx.get("ver_path"))
            except Exception as e:
                log_json("auto_learn_warn", {"action": "record_miss_failed", "error": str(e)})
        print_handoff(project_id, version, "Step4", f"编译失败: {error_msg[:200]}")
        sys.exit(1)
