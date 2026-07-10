"""
cjc/agent_spawn.py — 子Agent上下文生成 (自 agent_runner.py 拆分)
==================================================================
G1 拆分: 从 ~900 行的 agent_runner.py 中独立出 spawn 相关函数。

功能:
  - generate_subagent_context() 生成含 SKILL 注入的子Agent编译上下文
  - _format_context_as_prompt() 格式化为 AtomCode Prompt
"""

import os
import json
from datetime import datetime

from .config import ARCHIVES_DIR, GRAPH_DIR, BUILD_STEPS
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_text


def generate_subagent_context(project_id: str, version: str, task_type="build") -> None:
    """为子Agent生成编译任务上下文（含 SKILL 注入）

    这是主Agent委派子Agent的核心函数。
    输出一个包含 SKILL 规则、CangjieSkills 动态技能、项目信息的 JSON 上下文。

    Args:
        project_id: 项目标识
        version: 版本号
        task_type: build / test / verify / package

    Returns:
        dict: 子Agent上下文（可直接序列化为 JSON 传给子Agent）
    """
    from .registry import _resolve_project_path
    from .platform import detect_platform

    ver_path = os.path.join(_resolve_project_path(project_id), version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")

    manifest = {}
    if os.path.exists(manifest_path):
        manifest = load_yaml(manifest_path)

    # 加载 SKILL.md
    skill_path = os.path.join(os.path.dirname(GRAPH_DIR), "SKILL.md")
    skill_content = ""
    if os.path.exists(skill_path):
        with open(skill_path, "r") as f:
            skill_content = f.read()

    # 动态解析技能 (v2)
    resolved_skills = {}
    try:
        from .skills_manager import resolve_skill_for_task
        resolved_skills = resolve_skill_for_task(project_id, task_type)
    except Exception as e:
        print_status(f"skills_manager 执行出错 (不影响 spawn): {e}", "WARN")

    # 平台信息
    plat = detect_platform()

    # 生成子Agent上下文
    context = {
        "task": {
            "project": project_id,
            "version": version,
            "task_type": task_type,
            "created_at": timestamp(),
        },
        "environment": {
            "platform": plat["name"],
            "arch": plat["arch"],
            "cangjie_version": plat.get("cangjie_version", "unknown"),
        },
        "manifest": {
            "build_status": manifest.get("build_status", "registered"),
            "cangjie_version": manifest.get("cangjie_version", "1.0.5"),
            "quality_gates": manifest.get("quality_gates", {}),
        },
        "skills": {
            "skill_md": skill_content[:5000],  # SKILL.md 铁律
            "cangjie_skills": resolved_skills.get("skill_contents", {}),
            "resolved_skills": resolved_skills.get("resolved_skills", []),
        },
        "protocol": {
            "version": "2.0",
            "iron_rules": [
                "R1: 必须通过 cjc-run.py build 执行，禁止手动 cjpm build",
                "R2: 编译失败时先匹配知识图谱 (cjc-run.py engine)",
                "R3: 每踩一个坑必须记录到 notes.md",
                "R8: 所有对外发布的产物必须通过 G0-G5 质量门禁",
                "R10: 构建中断后使用 --resume-from=StepN 恢复",
                "R15: 每次提交前必须通过 workflow-check",
            ],
            "quality_gates": ["G0", "G1", "G2", "G3", "G4", "G5"],
            "completion_protocol": "子Agent完成后必须调用 cjc-run.py agent report <project> <version> 上报结果",
        },
        "workflow": {
            "steps": list(BUILD_STEPS.keys()),
            "build_cmd": f"cjc-run.py build {project_id} {version}",
            "verify_cmd": f"cjc-run.py verify-build {project_id} {version}",
            "finish_cmd": f"cjc-run.py finish {project_id} {version} success",
            "engine_cmd": 'cjc-run.py engine "<error message>"',
        },
    }

    # ─── review 任务类型补充 G6 ─────────────
    if task_type == "review":
        context["protocol"]["quality_gates"] = ["G0", "G1", "G2", "G3", "G4", "G5", "G6"]
        context["protocol"]["iron_rules"].extend([
            "RV1: 审核必须独立 — 审核 Agent 不得是同一项目的编译 Agent",
            "RV2: 全覆盖 — 上游每一公开 API 都必须被比对",
            "RV3: 证据落地 — 所有比对结果必须有文件存档",
            "RV5: 打回必记录 — 审核 FAIL 必须在 notes.md 注入打回记录",
        ])
        context["workflow"]["review_cmd"] = f"cjc-run.py agent spawn {project_id} {version} task_type=review"
        context["workflow"]["rework_cmd"] = f"cjc-run.py verify-build {project_id} {version} --rework=3"

    # ─── adapt 任务类型: 自动拆解 + 逐子任务委派 ─────
    if task_type == "adapt":
        context["protocol"]["task_type"] = "adapt"
        context["protocol"]["quality_gates"] = ["G0", "G1", "G2", "G3", "G4", "G5", "G6"]
        context["protocol"]["iron_rules"].extend([
            "AD1: 先分析再移植 — Phase 1 上游分析未完成不得开始 Phase 2 移植",
            "AD2: 逐模块验证 — 每个模块移植后必须编译通过再继续下一模块",
            "AD3: 审核不跳过 — Phase 4 G6 审核 FAIL 必须打回, 不可跳过归档",
        ])
        context["workflow"]["decompose_cmd"] = f"cjc-run.py decompose {project_id} {version} --format=prompt"
        context["workflow"]["dispatch_cmd"] = f"cjc-run.py agent dispatch <sub-task-ids> version={version}"
        # 注入拆解后的子任务清单
        try:
            from .decomposer import decompose
            sub_tasks = decompose(project_id, version, format="json")
            context["decomposed_tasks"] = sub_tasks
            phase_summary = {}
            for t in sub_tasks:
                phase_summary.setdefault(f"P{t['phase']}", []).append(t["type"])
            context["task_summary"] = phase_summary
        except Exception as e:
            context["decomposed_tasks"] = []
            context["task_summary"] = {"error": str(e)}

    # ─── B3 Agent 记忆注入: 回顾相似项目的历史经验 ─────────
    context["memory"] = {"available": False, "count": 0}
    try:
        from .agent_memory import inject_memory_to_context
        context = inject_memory_to_context(context, project_id, top_k=5)
    except Exception as e:
        log_json("error", {"phase": "agent_spawn", "action": "inject_memory", "project": project_id, "error": str(e)})
        print_status(f"Agent 记忆注入失败 (不影响 spawn): {e}", "WARN")

    return context


def _format_context_as_prompt(context):
    """将子Agent上下文格式化为 AtomCode 可用的 Prompt"""
    task = context["task"]
    env = context["environment"]
    manifest = context["manifest"]
    protocol = context["protocol"]
    workflow = context["workflow"]

    lines = [
        f"# 子Agent编译任务 — {task['project']} v{task['version']}",
        "",
        f"## 任务信息",
        f"- 项目: {task['project']}",
        f"- 版本: {task['version']}",
        f"- 类型: {task['task_type']}",
        f"- 创建时间: {task['created_at']}",
        "",
        f"## 环境",
        f"- 平台: {env['platform']} ({env['arch']})",
        f"- 仓颉版本: {env['cangjie_version']}",
        f"- 当前状态: {manifest.get('build_status', 'registered')}",
        "",
        "## 铁律 (不可违背)",
    ]
    for rule in protocol["iron_rules"]:
        lines.append(f"- **{rule}**")
    lines += [
        "",
        "## 执行步骤",
        f"1. 构建: `{workflow['build_cmd']}`",
        f"2. 验证: `{workflow['verify_cmd']}`",
        f"3. 错误匹配: `{workflow['engine_cmd']}`",
        f"4. 收尾: `{workflow['finish_cmd']}`",
        "",
        "## 完成协议",
        f"构建完成后，必须执行:",
        f"  cjc-run.py agent report {task['project']} {task['version']}",
        "",
        "## 已注入技能",
    ]
    for skill_name in context["skills"].get("resolved_skills", []):
        lines.append(f"- {skill_name}")
    if context["skills"].get("cangjie_skills"):
        for sname, sdata in context["skills"]["cangjie_skills"].items():
            lines.append(f"  - {sdata.get('title', sname)}")
    lines += [
        "",
        "---",
        f"*由主Agent于 {timestamp()} 委派*",
    ]
    return "\n".join(lines)
