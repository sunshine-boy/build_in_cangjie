"""cjc/agent_spot_check.py — 主Agent抽检 (拆分自 agent_collect.py)

拆出自 agent_collect.py L292-538:
  - spot_check_and_report: Phase 4 主Agent独立抽检
"""

import os

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, timestamp
from .io_helpers import save_text, load_yaml
from .agent_task import _ensure_tasks_dir, _list_tasks


def spot_check_and_report(collect_report=None, task_ids=None, auto_falsification=True):
    """Phase 4 抽检 — 主Agent独立重验子Agent自报结果

    对每个"已通过"项目，主Agent独立执行 verify-build → 逐门禁对比。
    若子Agent报 pass 但主Agent验 fail → 判定谎报 → 自动注入 notes.md。

    Args:
        collect_report: collect_and_check 的返回结果 (可选)
        task_ids: 要抽检的 task_id 列表
        auto_falsification: 是否自动标记谎报

    Returns:
        dict: {"status": "completed", "checked": int, "falsified": int, ...}
    """
    _ensure_tasks_dir()
    tasks = _list_tasks()

    if task_ids:
        tasks = [t for t in tasks if t.get("task_id") in task_ids]

    if not tasks:
        print_status("无子Agent任务可抽检", "WARN")
        return {"status": "empty", "checked": 0, "falsified": 0}

    # 从上一次汇总报告中获取"已通过"项目列表
    passed_projects = []
    if collect_report and collect_report.get("passed_projects"):
        passed_projects = collect_report["passed_projects"]
    else:
        # 自行过滤: 选取状态为 success 的任务
        passed_projects = [t for t in tasks if t.get("status") == "success"]

    print(format_step(f"Phase 4 抽检: {len(passed_projects)} 个项目"))
    print()

    falsification_list = []
    checked = 0

    for t in passed_projects:
        proj = t.get("project", "")
        ver = t.get("version", "")
        sub_gates = t.get("quality", {}).get("gates", {})

        if not proj or not ver:
            continue

        print(f"  🔍 抽检: {proj} v{ver}...")

        # 主Agent独立验证
        try:
            from .verify_core import run_verify
            from .registry import _resolve_project_path
            from .io_helpers import load_yaml

            proj_path = _resolve_project_path(proj)
            if not proj_path:
                continue

            ver_path = os.path.join(proj_path, ver)
            manifest_path = os.path.join(ver_path, "manifest.yaml")
            if not os.path.exists(manifest_path):
                print(f"    ⬚ 无 manifest.yaml, 跳过")
                continue

            manifest = load_yaml(manifest_path)
            results = run_verify(proj, ver, ver_path, manifest, check_g5=True)
            checked += 1

            # 对比门禁结果
            falsified = False
            actual_gates = {}
            for gk in ("G0", "G1", "G2", "G3", "G4", "G5"):
                sub_status = sub_gates.get(gk, "?")
                actual_status = results.get(gk, {}).get("status", "?")
                actual_gates[gk] = actual_status
                if sub_status == "pass" and actual_status == "fail":
                    falsified = True

            if falsified:
                falsification_list.append({
                    "project": proj, "version": ver,
                    "sub_gates": sub_gates, "actual_gates": actual_gates,
                    "rework_cmd": f"cjc-run.py verify-build {proj} {ver} --rework=3",
                })
                print(f"    ❌ 谎报检测: 子Agent自报通过但主Agent验出失败")
                for gk in ("G0", "G1", "G2", "G3", "G4", "G5"):
                    sub = sub_gates.get(gk, "?")
                    act = results.get(gk, {}).get("status", "?")
                    if sub != act:
                        print(f"       {gk}: 子报={sub} → 主验={act}")

                # 自动注入 notes.md
                if auto_falsification:
                    _inject_falsification_notes_local(ver_path, proj, sub_gates, actual_gates)
            else:
                print(f"    ✅ 一致, 子Agent自报可信")

        except Exception as e:
            print(f"    ⚠️ 抽检异常: {e}")

    # 汇总
    print(f"\n{'─' * 60}")
    print(f"  Phase 4 抽检完成: 检查 {checked} 个项目, "
          f"发现 {len(falsification_list)} 项谎报")
    if falsification_list:
        print(f"\n  ❌ 需执行打回重做 (Phase 5):")
        for f in falsification_list:
            print(f"    - {f['project']} v{f['version']}")
            print(f"      打回命令: {f['rework_cmd']}")

    return {
        "status": "completed",
        "checked": checked,
        "falsified": len(falsification_list),
        "falsification_list": falsification_list,
    }


def _inject_falsification_notes_local(ver_path: str, project_id: str, sub_gates, actual_gates) -> None:
    """将谎报记录注入 notes.md (本地函数)"""
    from .agent_collect_core import _inject_falsification_notes
    _inject_falsification_notes(ver_path, project_id, sub_gates, actual_gates)