"""cjc/decomposer.py — 主任务拆解为结构化子任务 (Phase 0)

功能:
  将 "适配 xxx 库" 的主任务自动拆解为多个可委派给子Agent的
  结构化子任务 (upstream_analysis → module_port_N → test_mapping → review)。
  每个子任务包含: id / type / target / skill 依赖 / 产出物 / 优先级。

用法:
  cjc-run.py decompose <project> [version] [--format=json|table|prompt]
  cjc-run.py agent spawn <project> [version] task=adapt   (自动触发 decompose)

输出:
  JSON 子任务列表，可直接喂入 agent dispatch。
"""

import os
import json
import sys
from datetime import datetime
from typing import Optional, List, Dict, Any, Tuple

# ─── 子任务类型常量 ───────────────────────────────────────
TASK_ANALYSIS  = "upstream_analysis"   # 上游分析: 枚举 API/模块/测试
TASK_PORT      = "module_port"         # 模块移植: 一个上游模块 → 一个子任务
TASK_TEST      = "test_mapping"        # 测试映射: 枚举上游测试 → 映射 Cangjie 验证
TASK_REVIEW    = "review"              # G6 审核: API 覆盖率 + 测试映射 + 签名校验
TASK_DOC       = "documentation"       # 文档生成: README / doc/design.md / feature_api.md
TASK_PACKAGE   = "package"             # 打包归档: cjpm.toml / manifest / CHANGELOG

# 子任务 skill 映射
TASK_SKILL_MAP = {
    TASK_ANALYSIS: ["analyze", "upstream", "cangjie-regulations"],
    TASK_PORT:     ["cjpm", "cjc", "cffi", "compile_option"],
    TASK_TEST:     ["unittest", "cjpm", "test_mapping"],
    TASK_REVIEW:   ["review_skill", "api_coverage", "test_mapping", "signature_check"],
    TASK_DOC:      ["documentation", "markdown"],
    TASK_PACKAGE:  ["cjpm", "packaging"],
}

# 子任务依赖关系 (先决条件)
TASK_PRECEDENCE = {
    TASK_ANALYSIS: [],                          # Phase 1: 无前置
    TASK_PORT:     [TASK_ANALYSIS],             # Phase 2: 需分析结果
    TASK_TEST:     [TASK_PORT],                 # Phase 3: 需移植完成
    TASK_DOC:      [TASK_PORT],                 # Phase 3.5: 可并行于 test
    TASK_REVIEW:   [TASK_PORT, TASK_TEST],      # Phase 4: 需移植+测试
    TASK_PACKAGE:  [TASK_REVIEW],               # Phase 5: 审核通过后打包
}


def decompose(project_id: str, version: str = "latest", manifest: Optional[dict] = None, format: str = "json") -> Any:
    """主入口: 从 manifest 自动拆解为子任务列表。

    Args:
        project_id: 项目标识 (如 "c/colorama4cj")
        version: 版本号
        manifest: 可选预加载的 manifest dict; None 则自动加载
        format: 输出格式 (json / table / prompt)

    Returns:
        list[dict]: 结构化子任务列表
    """
    if manifest is None:
        manifest = _load_manifest(project_id, version)

    tasks = _decompose_from_manifest(project_id, version, manifest)

    if format == "table":
        _print_table(tasks)
    elif format == "prompt":
        return _format_as_prompt(tasks, project_id)

    return tasks


def _load_manifest(project_id: str, version: str) -> dict:
    """加载 manifest.yaml"""
    from .registry import _resolve_project_path
    from .io_helpers import load_yaml

    ver_path = os.path.join(_resolve_project_path(project_id), version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        raise FileNotFoundError(f"manifest.yaml 不存在: {manifest_path}")
    return load_yaml(manifest_path) or {}


def _decompose_from_manifest(project_id: str, version: str, manifest: dict) -> List[dict]:
    """从 manifest 信息自动拆解子任务。"""
    source = manifest.get("source", {})
    upstream = source.get("upstream", "未知")
    upstream_version = source.get("upstream_version", "未知")
    language = source.get("adaptation", "未知语言 → Cangjie")
    modules = source.get("modules", [])

    tasks = []

    # ─── Phase 1: 上游分析 ─────────────────────────────────
    task_id = _gen_id(project_id, TASK_ANALYSIS)
    tasks.append({
        "id": task_id,
        "phase": 1,
        "type": TASK_ANALYSIS,
        "target": upstream,
        "project": project_id,
        "version": version,
        "skill": TASK_SKILL_MAP[TASK_ANALYSIS],
        "depends_on": TASK_PRECEDENCE[TASK_ANALYSIS],
        "description": f"分析上游 {upstream} v{upstream_version} 的模块结构、公开 API 清单、测试用例",
        "output": ["doc/api_coverage.md (草案)", "doc/test_list.md (草案)"],
        "priority": "P0",
        "status": "pending",
    })

    # ─── Phase 2: 模块移植 (每个上游模块一个子任务) ─────
    for i, mod in enumerate(modules):
        mod_name = mod.get("name", f"module_{i}")
        mod_upstream = mod.get("upstream", "未知")
        mod_lines = mod.get("upstream_lines", 0)
        mod_desc = mod.get("description", "")

        task_id = _gen_id(project_id, TASK_PORT, mod_name)
        tasks.append({
            "id": task_id,
            "phase": 2,
            "type": TASK_PORT,
            "target": mod_name,
            "project": project_id,
            "version": version,
            "skill": TASK_SKILL_MAP[TASK_PORT],
            "depends_on": [tasks[0]["id"]],  # 依赖上游分析
            "description": f"移植上游模块 {mod_upstream} ({mod_lines} 行) → Cangjie: {mod_desc}",
            "upstream_file": mod_upstream,
            "upstream_lines": mod_lines,
            "output": [f"src/{mod_name}/ (移植后源码)"],
            "priority": f"P{i+1}",
            "status": "pending",
        })

    # ─── Phase 3: 测试映射 ─────────────────────────────────
    task_id = _gen_id(project_id, TASK_TEST)
    tasks.append({
        "id": task_id,
        "phase": 3,
        "type": TASK_TEST,
        "target": "all",
        "project": project_id,
        "version": version,
        "skill": TASK_SKILL_MAP[TASK_TEST],
        "depends_on": [t["id"] for t in tasks if t["type"] == TASK_PORT],
        "description": f"枚举上游测试用例 → 映射每个测试到 Cangjie 验证手段",
        "output": ["doc/test_mapping.md"],
        "priority": "P1",
        "status": "pending",
    })

    # ─── Phase 3.5: 文档生成 (可选) ──────────────────────
    task_id = _gen_id(project_id, TASK_DOC)
    tasks.append({
        "id": task_id,
        "phase": 3,
        "type": TASK_DOC,
        "target": "all",
        "project": project_id,
        "version": version,
        "skill": TASK_SKILL_MAP[TASK_DOC],
        "depends_on": [t["id"] for t in tasks if t["type"] == TASK_PORT],
        "description": "生成 README.md / doc/design.md / doc/feature_api.md",
        "output": ["README.md", "doc/design.md", "doc/feature_api.md"],
        "priority": "P2",
        "status": "pending",
    })

    # ─── Phase 4: G6 审核 ─────────────────────────────────
    task_id = _gen_id(project_id, TASK_REVIEW)
    tasks.append({
        "id": task_id,
        "phase": 4,
        "type": TASK_REVIEW,
        "target": "all",
        "project": project_id,
        "version": version,
        "skill": TASK_SKILL_MAP[TASK_REVIEW],
        "depends_on": [tasks[-2]["id"], tasks[-1]["id"]],  # 依赖测试映射 + 文档
        "description": f"G6 审核: API 覆盖率 + 签名一致性 + 测试映射 → doc/review_report.md",
        "output": ["doc/review_report.md", "doc/api_coverage.md", "doc/test_mapping.md"],
        "priority": "P0",
        "status": "pending",
    })

    # ─── Phase 5: 打包归档 ────────────────────────────────
    task_id = _gen_id(project_id, TASK_PACKAGE)
    tasks.append({
        "id": task_id,
        "phase": 5,
        "type": TASK_PACKAGE,
        "target": project_id,
        "project": project_id,
        "version": version,
        "skill": TASK_SKILL_MAP[TASK_PACKAGE],
        "depends_on": [tasks[-1]["id"]],  # 依赖审核通过
        "description": "验证 cjpm.toml / manifest.yaml / CHANGELOG 完整性 → 归档发布",
        "output": ["cjpm.toml", "manifest.yaml (更新)", "CHANGELOG.md"],
        "priority": "P0",
        "status": "pending",
    })

    return tasks


def _gen_id(project_id: str, task_type: str, target: Optional[str] = None) -> str:
    """生成唯一子任务 ID。"""
    proj_slug = project_id.replace("/", "_").replace("-", "_")
    ts = datetime.now().strftime("%Y%m%d_%H%M")
    suffix = f"_{target}" if target else ""
    return f"TASK_{proj_slug}_{task_type}{suffix}_{ts}"


def _print_table(tasks: List[dict]) -> None:
    """表格格式打印子任务。"""
    print(f"\n{'=' * 90}")
    print(f"  任务拆解: {tasks[0]['project']}@{tasks[0]['version']}")
    print(f"{'=' * 90}")
    print(f"  {'Phase':<6} {'类型':<22} {'目标':<22} {'优先级':<8} {'依赖':<24}")
    print(f"  {'─'*6} {'─'*22} {'─'*22} {'─'*8} {'─'*24}")
    for t in tasks:
        deps = ", ".join(d[:20] for d in t["depends_on"]) if t["depends_on"] else "(无)"
        print(f"  P{t['phase']:<5} {t['type']:<22} {t['target']:<22} {t['priority']:<8} {deps:<24}")
    print(f"{'=' * 90}")
    print(f"  总计 {len(tasks)} 个子任务")
    print(f"{'=' * 90}")


def _format_as_prompt(tasks: List[dict], project_id: str) -> str:
    """格式化为子 Agent 委派提示词。"""
    lines = [
        f"## 任务拆解: {project_id}",
        f"",
        f"已自动拆解为 {len(tasks)} 个子任务, 按 Phase 1→5 顺序执行:",
        f"",
    ]
    for t in tasks:
        deps = ", ".join(d[:24] for d in t["depends_on"]) if t["depends_on"] else "无"
        lines.append(f"### [{t['priority']}] {t['id']}")
        lines.append(f"- 类型: {t['type']}")
        lines.append(f"- 目标: {t['target']}")
        lines.append(f"- 描述: {t['description']}")
        lines.append(f"- 前置依赖: {deps}")
        lines.append(f"- 产出物: {', '.join(t['output'])}")
        lines.append(f"- 推荐技能: {', '.join(t['skill'])}")
        lines.append("")

    lines.append("## 执行建议")
    lines.append("1. Phase 1 优先执行 (上游分析)")
    lines.append("2. Phase 2 各模块可并行移植")
    lines.append("3. Phase 3-5 按依赖关系串行")
    lines.append("4. Phase 4 审核 FAIL 时触发 verify-build --rework")
    lines.append("")

    return "\n".join(lines)


def generate_dispatch_plan(tasks: List[dict], project_id: str, version: str) -> dict:
    """将拆解后的子任务清单转换为 agent dispatch 可消费的调度计划。

    Args:
        tasks: decompose() 输出的子任务列表
        project_id: 项目标识
        version: 版本号

    Returns:
        dict: {
            "phases": {phase_num: [task_ids]},
            "dispatch_commands": [str],  # 逐条 agent dispatch 命令
            "parallel_groups": [[task_ids]],  # 可并行的子任务组
        }
    """
    phases = defaultdict(list)
    for t in tasks:
        phases[t["phase"]].append(t["id"])

    # 按 Phase 生成 dispatch 命令
    commands = []
    for phase in sorted(phases.keys()):
        phase_tasks = phases[phase]
        cmd = f"cjc-run.py agent dispatch {' '.join(phase_tasks)} version={version}"
        commands.append(cmd)

    # 可并行组: Phase 2 内 module_port 可并行
    parallel_groups = []
    for t in tasks:
        if t["type"] == TASK_PORT:
            parallel_groups.append([t["id"]])
    if parallel_groups:
        # 同 phase 的 port 可合并为并行组
        parallel_groups = [ [t["id"] for t in tasks if t["type"] == TASK_PORT and t["phase"] == p]
                           for p in sorted(set(t["phase"] for t in tasks if t["type"] == TASK_PORT)) ]
        parallel_groups = [g for g in parallel_groups if g]

    return {
        "phases": dict(phases),
        "dispatch_commands": commands,
        "parallel_groups": parallel_groups,
        "total_tasks": len(tasks),
    }


def cmd_decompose(args: List[str]) -> None:
    """CLI 入口: cjc-run.py decompose <project> [version] [--format=json|table|prompt] [--auto-build]

    参数:
      --auto-build  拆解后自动执行 build + verify-build (适配完成即验证)
    """
    if not args:
        print("用法: cjc-run.py decompose <project> [version] [--format=json|table|prompt] [--auto-build]")
        sys.exit(1)

    project_id = args[0]
    version = "latest"
    fmt = "table"
    auto_build = False

    for a in args[1:]:
        if a.startswith("--format="):
            fmt = a.split("=", 1)[1]
        elif a == "--auto-build":
            auto_build = True
        elif not a.startswith("--"):
            version = a

    try:
        tasks = decompose(project_id, version, format=fmt)

        if fmt == "json":
            output = json.dumps(tasks, ensure_ascii=False, indent=2)
            print(output)
        elif fmt == "prompt":
            print(tasks)  # already formatted as string
        else:
            # table already printed inside decompose
            pass

        # 自动保存到 _agent_contexts/ 目录
        from .config import ARCHIVES_DIR
        ctx_dir = os.path.join(ARCHIVES_DIR, "_agent_contexts")
        os.makedirs(ctx_dir, exist_ok=True)
        save_file = os.path.join(ctx_dir, f"{project_id.replace('/', '_')}-{version}-decomposed.json")
        with open(save_file, 'w', encoding='utf-8') as f:
            f.write(json.dumps(tasks, ensure_ascii=False, indent=2))
        print(f"\n  📄 子任务清单已保存: {save_file}")

        # ─── --auto-build: 自动执行构建+验证 ─────────────
        if auto_build:
            print(f"\n{'=' * 50}")
            print(f"  🔄 --auto-build 触发: 自动执行构建+验证")
            print(f"{'=' * 50}")
            _auto_build(project_id, version, tasks)

    except FileNotFoundError as e:
        print(f"❌ {e}")
        sys.exit(1)
    except Exception as e:
        print(f"❌ 任务拆解失败: {e}")
        sys.exit(1)


def _auto_build(project_id: str, version: str, tasks: List[dict]) -> None:
    """自动执行构建与验证管线 (--auto-build 模式)

    流程:
      1. 对每个 P2 module_port 子任务执行 build
      2. 对所有 P3/P4/P5 子任务执行 verify-build (G0-G6)
      3. 输出最终质量门禁结果
    """
    from .agent_runner_core import execute_and_report

    # Phase A: 构建所有模块
    port_tasks = [t for t in tasks if t["type"] == TASK_PORT]
    print(f"\n  构建阶段: {len(port_tasks)} 个模块")
    for t in port_tasks:
        print(f"    ⏳ 构建 {t['target']}...")
        result = execute_and_report(project_id, version, "build")
        status = result.get("status", "unknown")
        print(f"    {'✅' if status == 'success' else '❌'} {t['target']}: {status}")

    # Phase B: 质量门禁 (含 G6)
    print(f"\n  质量门禁阶段:")
    result = execute_and_report(project_id, version, "build")

    # 打印汇总
    gates = result.get("quality", {}).get("gates", {})
    print(f"\n  {'─' * 40}")
    print("  G0-G6 质量门禁汇总:")
    all_pass = True
    for gk, gv in gates.items():
        icon = {"pass": "✅", "fail": "❌", "partial": "🟡", "pending": "⬚", "skipped": "⏭️"}.get(gv, "⬚")
        print(f"    {icon} {gk}: {gv}")
        if gv != "pass":
            all_pass = False
    print(f"  {'─' * 40}")

    if all_pass:
        print(f"\n  ✅ 全部门禁通过 — 适配完成可归档")
    else:
        print(f"\n  ❌ 门禁未全部通过 — 需排查修复")
        rework = result.get("rework", {}).get("rework_cmd", "")
        if rework:
            print(f"  🔄 打回命令: {rework}")
