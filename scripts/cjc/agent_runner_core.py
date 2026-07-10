"""cjc/agent_runner_core.py — AI Agent 协作框架 v2: 执行+DSL生成 (拆分阶段3: 自 agent_runner.py 拆出)

机械拆分自 agent_runner.py L64-200 + L423-550 (execute_and_report/_gen_dsl/
_gen_magic_cli_prompt/_gen_aceharness_workflow_step) + 顶部 agent_task/topology/spawn/collect 路由 import。
下游 `from ..agent_runner import execute_and_report/cmd_agent` (dispatch_executor/agent_collect) +
`from cjc.agent_runner import cmd_agent` (cjc-run.py) 经壳 re-export 透传不变。
"""
import os
import re
import json
from datetime import datetime

from .config import ARCHIVES_DIR, GRAPH_DIR, BUILD_STEPS
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_yaml, save_text, load_text

# ─── P3-3: 从 agent_task 导入任务管理与分区函数 ─────────
# 保持向后兼容: agent_runner._list_tasks 等仍可导入
from .agent_task import (
    _TASKS_DIR,
    _task_path,
    _ensure_tasks_dir,
    _list_tasks,
    _agent_task_summary,
    PARTITIONS,
    PARTITION_NAMES,
    _get_partition,
    _partition_tasks,
    _list_projects_by_partition,
)

# 路由到 agent_topology (G1 拆分)
from .agent_topology import _show_agent_topology

# 跅由到 agent_spawn / agent_collect (G1 拆分)
from .agent_spawn import generate_subagent_context, _format_context_as_prompt
from .agent_collect import collect_and_check, _super_collect


# ─── 子Agent执行并上报 ───

def execute_and_report(project_id: str, version: str, task_type="build") -> None:
    """子Agent执行编译并上报结果 (异步模式)

    子Agent调用此函数完成工作流:
      1. 执行 build �管线
      2. 执行 verify-build (含 G5)
      3. 生成结构化结果 JSON
      4. 保存到 _agent_tasks/ 目录供主Agent collect

    Returns:
        dict: 结构化结果
    """
    _ensure_tasks_dir()

    print(format_step(f"子Agent执行: {project_id} v{version} ({task_type})"))

    # Step 1: 执行构建
    print_status("[1/3] 执行构建管线...", "STEP")
    build_success = True
    build_error = ""
    try:
        from .driver import cmd_build
        cmd_build([project_id, version])
    except SystemExit as e:
        build_success = e.code == 0 if e.code is not None else False
        build_error = f"构建异常退出: code={e.code}"
    except Exception as e:
        build_success = False
        build_error = str(e)
        log_json("error", {"phase": "agent_build", "project": project_id, "error": str(e)})

    # Step 2: 执行质量门禁验证 (含 G5)
    print_status("[2/3] 执行质量门禁...", "STEP")
    gate_results = {}
    verify_success = False
    verify_error = ""

    try:
        from .verify import run_verify
        from .registry import _resolve_project_path

        ver_path = os.path.join(_resolve_project_path(project_id), version)
        manifest_path = os.path.join(ver_path, "manifest.yaml")
        manifest = load_yaml(manifest_path) if os.path.exists(manifest_path) else {}

        gate_results = run_verify(project_id, version, ver_path, manifest, check_g5=True)

        # 更新 manifest
        manifest["quality_gates"] = {k: v.get("status") if isinstance(v, dict) else v
                                    for k, v in gate_results.items()}
        manifest["quality_gates_detail"] = gate_results
        manifest["last_verified_at"] = timestamp()
        if os.path.exists(manifest_path):
            save_yaml(manifest_path, manifest)

        all_pass = all(
            isinstance(v, dict) and v.get("status") == "pass"
            or v == "pass"
            for v in gate_results.values()
        )
        verify_success = all_pass

        if not all_pass:
            failed = []
            for gk, gv in gate_results.items():
                s = gv.get("status") if isinstance(gv, dict) else gv
                if s != "pass":
                    failed.append(f"{gk}={s}")
            verify_error = "; ".join(failed)

    except Exception as e:
        verify_success = False
        verify_error = str(e)
        log_json("error", {"phase": "agent_verify", "project": project_id, "error": str(e)})

    # Step 3: 生成结构化结果
    print_status("[3/3] 生成结果报告...", "STEP")
    task_id = f"{project_id.replace('/', '_')}-{version}-{datetime.now().strftime('%Y%m%d%H%M%S')}"

    result = {
        "task_id": task_id,
        "project": project_id,
        "version": version,
        "task_type": task_type,
        "status": "success" if verify_success else "failed",
        "build": {
            "success": build_success,
            "error": build_error if not build_success else "",
        },
        "quality": {
            "success": verify_success,
            "error": verify_error if not verify_success else "",
            "gates": {
                gk: gv.get("status") if isinstance(gv, dict) else gv
                for gk, gv in gate_results.items()
            },
            "gates_detail": {
                gk: gv.get("detail", {}) if isinstance(gv, dict) else {}
                for gk, gv in gate_results.items()
            },
        },
        "rework": {
            "needed": not verify_success,
            "rework_cmd": f"cjc-run.py verify-build {project_id} {version} --rework=3" if not verify_success else "",
        },
        "timestamp": timestamp(),
        "agent": "sub-agent",
    }

    # 保存结果
    save_text(_task_path(task_id), json.dumps(result, ensure_ascii=False, indent=2))

    # ─── B3 Agent 记忆持久化: 记录构建经验 ─────────────
    try:
        from .agent_memory import record_experience
        error_patterns = []
        if build_error:
            error_patterns.append(build_error[:200])
        if verify_error:
            error_patterns.append(verify_error[:200])
        record_experience(
            project_id, version,
            build_success=verify_success,
            error_patterns=error_patterns,
            gate_results=gate_results,
        )
    except Exception as e:
        log_json("error", {"phase": "agent_report", "action": "record_experience", "project": project_id, "error": str(e)})
        print_status(f"Agent 经验记录失败 (不影响产物): {e}", "WARN")

    print_status(f"子Agent完成: {project_id} v{version}", "OK" if verify_success else "ERROR")
    print(f"  Task ID: {task_id}")
    if not verify_success:
        print(f"  问题: {verify_error}")
        print(f"  打回: {result['rework']['rework_cmd']}")

    return result


# ─── v1 向后兼容辅助函数 ───

def _gen_dsl(project_id: str, version: str) -> None:
    """生成 CangjieMagic DSL (v1 向后兼容)

    安全: project_id/version 来自用户输入, 直接拼到 DSL 字面量, 必须白名单过滤
    防止引号/反斜杠/换行/DSL 转义符破坏语法或注入指令 (P2-3)
    """
    # 白名单: 仅允许字母数字下划线点斜杠短横, 长度上限 64, 其余字符替换为下划线
    safe_id = re.sub(r'[^a-zA-Z0-9_./\-]', '_', str(project_id))[:64] or "unnamed"
    safe_ver = re.sub(r'[^a-zA-Z0-9_./\-]', '_', str(version))[:32] or "0.1.0"
    safe_name = re.sub(r'[^a-zA-Z0-9_]', '_', safe_id)  # 类名仅允许标识符字符

    dsl_code = f'''import magic.dsl.*
import magic.prelude.*
import magic.tool.*

// ============================================================
// build_in_cangjie — {safe_id} v{safe_ver} 构建 Agent
// 自动生成时间: {timestamp()}
// 依赖: CangjieMagic 1.0.0+
// ============================================================

/// 执行 cjc-run.py 命令的工具
@tool
func cjc_run(args: String): String {{
    let result = Process.run("python3", ["cjc-run.py"] + args.split(" "))
    return result.stdout
}}

/// 注册并初始化项目
@tool
func init_project(): String {{
    return cjc_run("init {safe_id} {safe_ver}")
}}

/// 执行完整 10 步构建 (支持 --resume-from)
@tool
func build_project(resume_from: String = ""): String {{
    let args = "build {safe_id} {safe_ver}"
    let cmd = if (resume_from != "") {{ args + " --resume-from=" + resume_from }} else {{ args }}
    return cjc_run(cmd)
}}

/// 匹配错误知识图谱 + RAG CangjieCorpus 兜底
@tool
func match_error(error_msg: String): String {{
    return cjc_run("engine \\"" + error_msg + "\\"")
}}

/// 执行预扫描检查
@tool
func pre_scan_project(): String {{
    return cjc_run("pre-scan {safe_id}")
}}

/// 运行 G0-G5 质量门禁
@tool
func verify_project(): String {{
    return cjc_run("verify-build {safe_id} {safe_ver}")
}}

/// 收尾归档并生成补丁
@tool
func finish_project(status: String = "success"): String {{
    return cjc_run("finish {safe_id} {safe_ver} " + status)
}}

/// 搜索 CangjieCorpus 官方文档
@tool
func search_docs(query: String): String {{
    return cjc_run("corpus search \\"" + query + "\\"")
}}

/// 自动生成补丁
@tool
func generate_patches(): String {{
    return cjc_run("refresh-patch {safe_id} {safe_ver} --auto")
}}

/// {safe_id} v{safe_ver} 构建 Agent
@agent[
    model: "deepseek:deepseek-chat",
    system: "你是 build_in_cangjie 构建 Agent，负责仓颉项目的自动化编译。"
            + "严格按照 10 步构建流程执行。"
            + "编译失败时先使用 match_error 工具查询知识图谱。"
            + "构建中断后使用 --resume-from 恢复。"
            + "完成后必须 verify_project 检查 G0-G5 质量门禁。",
    tools: [init_project, build_project, match_error, pre_scan_project,
            verify_project, finish_project, search_docs, generate_patches],
]
class {safe_name}_BuildAgent {{
    var current_step: Int64 = 0
    var build_status: String = "idle"

    func run() -> String {{
        let result = build_project()
        this.current_step = 10
        this.build_status = "completed"
        return result
    }}
}}
'''
    return dsl_code


def _gen_magic_cli_prompt(project_id: str, version: str) -> None:
    """生成 Magic-CLI 自然语言触发 (v1 向后兼容)"""
    if not project_id:
        return {"error": "请指定项目 ID"}
    return {
        "build": f"构建 {project_id} v{version}，使用 cjc-run.py build 执行",
        "verify": f"验证 {project_id} v{version} 是否通过 G0-G5 质量门禁",
        "fix-and-retry": f"{project_id} v{version} 构建失败，先匹配引擎再断点恢复",
    }


def _gen_aceharness_workflow_step(project_id: str, version: str, step_name="build") -> None:
    """生成 ACEHarness 工作流步骤 (v1 向后兼容)"""
    return {
        "name": step_name,
        "project": project_id,
        "version": version,
        "tool": "build_in_cangjie",
        "commands": [
            f"cjc-run.py build {project_id} {version}",
            f"cjc-run.py verify-build {project_id} {version}",
            f"cjc-run.py finish {project_id} {version} success",
        ],
    }
