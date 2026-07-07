"""
cjc/agent_collect.py — 主Agent汇总检查 (自 agent_runner.py 拆分)
===================================================================
G1 拆分: 从 ~900 行的 agent_runner.py 中独立出 collect 相关函数。

功能:
  - collect_and_check()     汇总子Agent结果，检查质量，打回不合格项
  - _super_collect()        跨分区超级汇总 (B4 多主Agent)
"""

import os
from datetime import datetime

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import save_text

# 从 agent_task 导入任务管理函数 (同 agent_runner.py 的原始导入路径)
from .agent_task import (
    _TASKS_DIR,
    _task_path,
    _ensure_tasks_dir,
    _list_tasks,
    PARTITION_NAMES,
    _partition_tasks,
)


def collect_and_check(task_ids=None, auto_rework=True):
    """主Agent汇总子Agent结果，检查质量，打回不合格项

    Args:
        task_ids: 要汇总的 task_id 列表 (None = 汇总所有)
        auto_rework: 是否自动标记打回

    Returns:
        dict: 汇总报告
    """
    _ensure_tasks_dir()
    tasks = _list_tasks()

    if task_ids:
        tasks = [t for t in tasks if t.get("task_id") in task_ids]

    if not tasks:
        print_status("无子Agent任务可汇总", "WARN")
        return {"status": "empty", "tasks": []}

    print(format_step(f"主Agent汇总: {len(tasks)} 个子Agent结果"))
    print(f"\n{'─' * 60}")

    # 汇总统计
    total = len(tasks)
    passed = sum(1 for t in tasks if t.get("status") == "success")
    failed = sum(1 for t in tasks if t.get("status") == "failed")
    rework_needed = sum(1 for t in tasks if t.get("rework", {}).get("needed"))

    print(f"  总计: {total} | ✅ 通过: {passed} | ❌ 失败: {failed} | 🔄 需打回: {rework_needed}")
    print()

    # 逐项检查
    summary_lines = ["# 主Agent质量汇总报告", "",
                     f"**生成时间**: {timestamp()}", "",
                     f"| 项目 | 版本 | 构建 | G0 | G1 | G2 | G3 | G4 | G5 | 总评 |",
                     f"|------|------|:----:|:--:|:--:|:--:|:--:|:--:|:--:|:----:|"]

    rework_list = []

    for t in tasks:
        proj = t.get("project", "?")
        ver = t.get("version", "?")
        build_ok = t.get("build", {}).get("success", False)
        gates = t.get("quality", {}).get("gates", {})

        g0 = gates.get("G0", "?")
        g1 = gates.get("G1", "?")
        g2 = gates.get("G2", "?")
        g3 = gates.get("G3", "?")
        g4 = gates.get("G4", "?")
        g5 = gates.get("G5", "?")

        # 图表化
        status_icon = "✅" if t.get("status") == "success" else "❌"

        summary_lines.append(
            f"| {proj} | {ver} | {'✅' if build_ok else '❌'} | "
            f"{'✅' if g0=='pass' else '❌' if g0=='fail' else '⬚'} | "
            f"{'✅' if g1=='pass' else '❌' if g1=='fail' else '⬚'} | "
            f"{'✅' if g2=='pass' else '❌' if g2=='fail' else '⬚'} | "
            f"{'✅' if g3=='pass' else '🟡' if g3=='partial' else '⬚'} | "
            f"{'✅' if g4=='pass' else '❌' if g4=='fail' else '⬚'} | "
            f"{'✅' if g5=='pass' else '🟡' if g5=='partial' else '❌' if g5=='fail' else '⏭️'} | "
            f"{status_icon} |"
        )

        # 收集需要打回的项目
        # 规则: G0/G1/G2/G4 任一 fail → 必须打回; G5 fail → 打回; G3 pending 不阻塞
        rework_reasons = []
        if not build_ok:
            rework_reasons.append("构建失败")
        for gk, raw in [("G0", g0), ("G1", g1), ("G2", g2), ("G4", g4)]:
            if raw == "fail":
                rework_reasons.append(f"{gk}未通过")
        if g5 == "fail":
            rework_reasons.append("G5功能完备性不达标 (<50%)")

        if rework_reasons:
            rework_list.append({
                "project": proj,
                "version": ver,
                "reasons": "; ".join(rework_reasons),
                "task_id": t.get("task_id", ""),
                "rework_cmd": f"cjc-run.py verify-build {proj} {ver} --rework=3",
            })

    # 汇总报告
    summary_lines += ["", "## 需要打回的项目", ""]
    if rework_list:
        for r in rework_list:
            summary_lines.append(f"- ❌ {r['project']} v{r['version']}: {r['reasons']}")
            summary_lines.append(f"  打回命令: `{r['rework_cmd']}`")
            summary_lines.append("")
    else:
        summary_lines.append("- 所有项目均通过 ✅")

    summary_lines += ["", "---", f"*由主Agent于 {timestamp()} 汇总*"]

    summary_text = "\n".join(summary_lines)
    print(summary_text)

    # 保存汇总报告
    summary_path = os.path.join(_TASKS_DIR, f"_collect_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md")
    save_text(summary_path, summary_text)
    print(f"\n  汇总报告: {summary_path}")

    # 自动打回标记
    if auto_rework and rework_list:
        print(f"\n{'─' * 60}")
        print(f"  🔄 自动打回 {len(rework_list)} 个不合格项目:")
        for r in rework_list:
            print(f"    ❌ {r['project']} v{r['version']}")
            print(f"       {r['rework_cmd']}")

    return {
        "status": "completed",
        "total": total,
        "passed": passed,
        "failed": failed,
        "rework_needed": len(rework_list),
        "rework_list": rework_list,
        "summary_path": summary_path,
    }


def _super_collect(auto_rework=True):
    """超级汇总: 跨所有分区的汇总报告

    遍历所有分区, 分别汇总并将结果合成为一份全局报告。
    """
    _ensure_tasks_dir()
    tasks = _list_tasks()
    if not tasks:
        print_status("无子Agent任务可汇总", "WARN")
        return {"status": "empty", "tasks": []}

    # 按分区分组
    partitioned = _partition_tasks(tasks)
    all_passed = 0
    all_failed = 0
    all_total = len(tasks)
    all_rework = 0
    all_rework_list = []

    print(format_step(f"🌟 超级汇总 — 跨分区 ({all_total} 个子Agent)"))
    print()

    for pname in PARTITION_NAMES:
        ptasks = partitioned.get(pname, [])
        if not ptasks:
            print(f"  [{pname}] 无任务")
            continue

        passed = sum(1 for t in ptasks if t.get("status") == "success")
        failed = sum(1 for t in ptasks if t.get("status") == "failed")
        rework = sum(1 for t in ptasks if t.get("rework", {}).get("needed"))
        all_passed += passed
        all_failed += failed
        all_rework += rework

        print(f"  📋 分区 [{pname}] — {len(ptasks)} 项目 | ✅ {passed} | ❌ {failed} | 🔄 {rework}")

        # 收集打回清单
        for t in ptasks:
            if t.get("rework", {}).get("needed"):
                all_rework_list.append({
                    "project": t.get("project", "?"),
                    "version": t.get("version", "?"),
                    "task_id": t.get("task_id", ""),
                    "partition": pname,
                })

    # 全局统计
    print(f"\n  {'═' * 50}")
    print(f"  全局: {all_total} 项目 | ✅ {all_passed} | ❌ {all_failed} | 🔄 {all_rework}")
    print(f"  通过率: {all_passed / max(all_total, 1) * 100:.0f}%")
    print(f"  {'═' * 50}")

    # 打回清单
    if all_rework_list:
        print(f"\n  🔄 需打回 ({len(all_rework_list)}):")
        for r in all_rework_list:
            print(f"     [{r['partition']}] ❌ {r['project']} v{r['version']}")
            print(f"       打回: cjc-run.py verify-build {r['project']} {r['version']} --rework=3")

    # 保存汇总报告
    summary_path = os.path.join(
        _TASKS_DIR,
        f"_super_collect_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    )
    summary_lines = [
        "# 🌟 超级汇总报告",
        "",
        f"**生成时间**: {timestamp()}",
        "",
        f"| 分区 | 项目数 | ✅ 通过 | ❌ 失败 | 🔄 需打回 |",
        f"|------|--------|--------|--------|----------|",
    ]
    for pname in PARTITION_NAMES:
        pt = partitioned.get(pname, [])
        if pt:
            p_pass = sum(1 for t in pt if t.get("status") == "success")
            p_fail = sum(1 for t in pt if t.get("status") == "failed")
            p_rework = sum(1 for t in pt if t.get("rework", {}).get("needed"))
            summary_lines.append(f"| {pname} | {len(pt)} | {p_pass} | {p_fail} | {p_rework} |")
    summary_lines += [
        f"| **总计** | **{all_total}** | **{all_passed}** | **{all_failed}** | **{all_rework}** |",
    ]
    save_text(summary_path, "\n".join(summary_lines))

    print(f"\n  汇总报告: {summary_path}")

    return {
        "status": "completed",
        "total": all_total,
        "passed": all_passed,
        "failed": all_failed,
        "rework_needed": all_rework,
        "rework_list": all_rework_list,
        "partitions": {p: len(partitioned.get(p, [])) for p in PARTITION_NAMES},
    }
