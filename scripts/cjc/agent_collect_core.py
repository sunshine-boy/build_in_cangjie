"""cjc/agent_collect_core.py — 主Agent汇总检查 (拆分自 agent_collect.py)

拆出自 agent_collect.py:
  - collect_and_check: 汇总子Agent结果
  - _super_collect: 跨分区超级汇总
  - _inject_falsification_notes: 谎报记录注入
"""

import os
from datetime import datetime

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, timestamp
from .io_helpers import save_text
from .agent_task import _ensure_tasks_dir, _list_tasks, PARTITIONS, PARTITION_NAMES, _get_partition


def collect_and_check(task_ids=None, auto_rework=True):
    """主Agent汇总子Agent结果，检查质量，打回不合格项"""
    _ensure_tasks_dir()
    tasks = _list_tasks()
    if task_ids:
        tasks = [t for t in tasks if t.get("task_id") in task_ids]
    if not tasks:
        print_status("无子Agent任务可汇总", "WARN")
        return {"status": "empty", "tasks": []}

    print(format_step(f"主Agent汇总: {len(tasks)} 个子Agent结果"))
    print(f"\n{'─' * 60}")

    total = len(tasks)
    passed = sum(1 for t in tasks if t.get("status") == "success")
    failed = sum(1 for t in tasks if t.get("status") == "failed")
    rework_needed = sum(1 for t in tasks if t.get("rework", {}).get("needed"))
    print(f"  总计: {total} | ✅ 通过: {passed} | ❌ 失败: {failed} | 🔄 需打回: {rework_needed}\n")

    summary_lines = [
        "# 主Agent质量汇总报告", "",
        f"**生成时间**: {timestamp()}", "",
        "| 项目 | 版本 | 构建 | G0 | G1 | G2 | G3 | G4 | G5 | 总评 |",
        "|------|------|:----:|:--:|:--:|:--:|:--:|:--:|:--:|:----:|",
    ]
    rework_list = []

    for t in tasks:
        proj = t.get("project", "?")
        ver = t.get("version", "?")
        build_ok = t.get("build", {}).get("success", False)
        gates = t.get("quality", {}).get("gates", {})
        g0, g1, g2, g3, g4, g5 = [gates.get(g, "?") for g in ("G0", "G1", "G2", "G3", "G4", "G5")]

        summary_lines.append(
            f"| {proj} | {ver} | {'✅' if build_ok else '❌'} | "
            f"{'✅' if g0=='pass' else '❌' if g0=='fail' else '⬚'} | "
            f"{'✅' if g1=='pass' else '❌' if g1=='fail' else '⬚'} | "
            f"{'✅' if g2=='pass' else '❌' if g2=='fail' else '⬚'} | "
            f"{'✅' if g3=='pass' else '🟡' if g3=='partial' else '⬚'} | "
            f"{'✅' if g4=='pass' else '❌' if g4=='fail' else '⬚'} | "
            f"{'✅' if g5=='pass' else '🟡' if g5=='partial' else '❌' if g5=='fail' else '⏭️'} | "
            f"{'✅' if t.get('status') == 'success' else '❌'} |"
        )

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
                "project": proj, "version": ver, "reasons": "; ".join(rework_reasons),
                "rework_cmd": f"cjc-run.py verify-build {proj} {ver} --rework=3",
            })

    # 打印汇总表
    print("\n".join(summary_lines))
    print()

    if rework_list:
        print(f"\n  ❌ {len(rework_list)} 个项目需要打回重做:")
        for r in rework_list:
            print(f"    - {r['project']} v{r['version']}: {r['reasons']}")
            if auto_rework:
                print(f"      打回命令: {r['rework_cmd']}")
    else:
        print(f"\n  ✅ 所有项目均通过质量门禁")

    if rework_list and auto_rework:
        print(f"\n  {'─' * 60}")
        print(f"  自动打回标记完成 (执行 verify-build --rework=3 以重做)")

    # 保存汇总报告
    summary_path = os.path.join(
        os.path.dirname(os.path.dirname(ARCHIVES_DIR)),
        "_agent_tasks",
        f"_collect_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    )

    summary_text = "\n".join(summary_lines) + "\n\n"
    if rework_list:
        summary_text += "## 需要打回的项目\n\n"
        for r in rework_list:
            summary_text += f"- ❌ {r['project']} v{r['version']}: {r['reasons']}\n"
            summary_text += f"  打回命令: `{r['rework_cmd']}`\n\n"
    else:
        summary_text += "## 需要打回的项目\n\n- 所有项目均通过 ✅\n\n"
    summary_text += f"---\n*由主Agent于 {timestamp()} 汇总*\n"

    save_text(summary_path, summary_text)
    print(f"\n  汇总报告: {summary_path}")

    return {
        "status": "completed", "total": total, "passed": passed, "failed": failed,
        "rework_needed": len(rework_list), "rework_list": rework_list, "summary_path": summary_path,
    }


def _super_collect(auto_rework=True):
    """跨分区超级汇总 (B4 多主Agent)"""
    print(format_step("跨分区超级汇总"))
    all_tasks = _list_tasks()
    if not all_tasks:
        print_status("无子Agent任务可汇总", "WARN")
        return {"status": "empty", "partitions": {}}

    # 按分区汇总
    partitioned = {}
    for p_name in PARTITION_NAMES:
        p_key = _get_partition(p_name)
        pt = [t for t in all_tasks if t.get("partition", "default") == str(p_key)]
        if pt:
            partitioned[p_name] = pt

    grand_total = 0
    grand_passed = 0
    grand_failed = 0
    grand_rework = 0

    for pname, pt in sorted(partitioned.items()):
        p_pass = sum(1 for t in pt if t.get("status") == "success")
        p_fail = sum(1 for t in pt if t.get("status") == "failed")
        p_rework = sum(1 for t in pt if t.get("rework", {}).get("needed"))
        print(f"  [{pname}] {len(pt)} 任务, {p_pass}✅ {p_fail}❌ {p_rework}🔄")
        grand_total += len(pt)
        grand_passed += p_pass
        grand_failed += p_fail
        grand_rework += p_rework

    print(f"\n  总计: {grand_total} | ✅ 通过: {grand_passed} | ❌ 失败: {grand_failed} | 🔄 需打回: {grand_rework}")

    summary_path = os.path.join(
        os.path.dirname(os.path.dirname(ARCHIVES_DIR)),
        "_agent_tasks",
        f"_super_collect_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    )
    summary_lines = [
        "# 🌟 超级汇总报告", "", f"**生成时间**: {timestamp()}", "",
        "| 分区 | 任务数 | 通过 | 失败 | 需打回 |",
        "|------|:-----:|:---:|:---:|:-----:|",
    ]
    for pname, pt in sorted(partitioned.items()):
        p_pass = sum(1 for t in pt if t.get("status") == "success")
        p_fail = sum(1 for t in pt if t.get("status") == "failed")
        p_rework = sum(1 for t in pt if t.get("rework", {}).get("needed"))
        summary_lines.append(f"| {pname} | {len(pt)} | {p_pass} | {p_fail} | {p_rework} |")
    summary_lines.append(f"| **总计** | **{grand_total}** | **{grand_passed}** | **{grand_failed}** | **{grand_rework}** |")
    save_text(summary_path, "\n".join(summary_lines))
    print(f"\n  汇总报告: {summary_path}")

    return {"status": "completed", "partitions": {k: len(v) for k, v in partitioned.items()},
            "total": grand_total, "passed": grand_passed, "failed": grand_failed, "rework_needed": grand_rework}


def _inject_falsification_notes(ver_path: str, project_id: str, sub_gates, actual_gates) -> None:
    """将谎报记录注入 notes.md"""
    notes_path = os.path.join(ver_path, "notes.md") if ver_path else None
    falsification_entry = (
        f"\n---\n## 审核谎报记录 ({timestamp()})\n\n"
        f"**项目**: {project_id}\n"
        f"**子Agent自报门禁**: {sub_gates}\n"
        f"**主Agent验证门禁**: {actual_gates}\n"
        f"**判定**: 子Agent谎报 — 自报通过但主Agent验证不通过\n"
        f"**操作**: 自动打回重做\n"
    )
    print(f"\n  📝 谎报记录:\n{falsification_entry}")
    if notes_path:
        os.makedirs(os.path.dirname(notes_path), exist_ok=True)
        with open(notes_path, 'a', encoding='utf-8') as f:
            f.write(falsification_entry)