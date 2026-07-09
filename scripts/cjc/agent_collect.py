"""
cjc/agent_collect.py — 主Agent汇总检查 (自 agent_runner.py 拆分)
===================================================================
G1 拆分: 从 ~900 行的 agent_runner.py 中独立出 collect 相关函数。

功能:
  - collect_and_check()          汇总子Agent结果，检查质量，打回不合格项
  - spot_check_and_report()      Phase 4 抽检: 主Agent独立重验，防子Agent谎报
  - _super_collect()             跨分区超级汇总 (B4 多主Agent)
"""

import os
from datetime import datetime

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import save_text, save_yaml, load_yaml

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


# ─── Phase 4: 抽检 — 防子Agent谎报 ──────────────────────────

def _inject_falsification_notes(ver_path, project_id, sub_gates, actual_gates):
    """将谎报记录写入 notes.md"""
    notes_path = os.path.join(ver_path, "notes.md")
    falsification_entries = []
    for gk in ["G0", "G1", "G2", "G3", "G4", "G5", "G6"]:
        sub = sub_gates.get(gk, "?")
        actual = actual_gates.get(gk, {}).get("status", "?") if isinstance(actual_gates.get(gk), dict) else actual_gates.get(gk, "?")
        if sub == "pass" and actual == "fail":
            falsification_entries.append(f"{gk}: 子Agent报{icons.get(sub,'?')} 主Agent验{icons.get(actual,'?')} → ❌ 谎报")

    if not falsification_entries:
        return

    entry = (
        f"\n---\n"
        f"## ⚠️ 抽检谎报记录 ({timestamp()})\n\n"
        f"**触发阶段**: Phase 4 主Agent独立抽检\n"
        f"**项目**: {project_id}\n"
        f"**发现以下门禁谎报**:\n"
    )
    for fe in falsification_entries:
        entry += f"- {fe}\n"
    entry += (
        f"\n**判定**: 谎报 — 子Agent自报结果与主Agent独立验证不一致\n"
        f"**操作**: ❌ 强制打回重做\n"
        f"**状态**: 待重做\n"
    )

    os.makedirs(os.path.dirname(notes_path), exist_ok=True)
    with open(notes_path, 'a', encoding='utf-8') as f:
        f.write(entry)


icons = {"pass": "✅", "fail": "❌", "partial": "🟡", "pending": "⬚", "skipped": "⏭️"}


def spot_check_and_report(collect_report=None, task_ids=None, auto_falsification=True):
    """Phase 4 抽检: 主Agent独立重验，防子Agent谎报

    对 collect 标记为"通过"的项目, 主Agent独立执行 verify-build。
    如果主Agent验出 fail 而子Agent自报 pass → 判定为谎报，
    自动注入 notes.md 打回记录, 并返回谎报清单。

    Args:
        collect_report: collect_and_check() 的返回结果 (None 则自动运行 collect)
        task_ids: 要抽检的 task_id 列表 (None 则抽检全部"通过"项目)
        auto_falsification: 发现谎报是否自动标记打回

    Returns:
        dict: {
            "status": "completed" | "no_tasks" | "all_passed",
            "checked": N,            # 抽检项目数
            "passed": N,              # 主Agent验证也通过
            "falsified": N,           # 发现谎报的项目数
            "falsification_list": [   # 谎报详情
                {"project", "version", "falsified_gates": [...],
                 "rework_cmd", "notes_path"}
            ],
            "spot_check_report": str,  # 抽检报告路径
        }
    """
    _ensure_tasks_dir()

    # Step 1: 先执行 collect 获取"通过"项目列表
    if collect_report is None:
        print(format_step("Phase 4 抽检 — 先执行 Phase 3 汇总"))
        collect_report = collect_and_check(task_ids=task_ids, auto_rework=False)

    if collect_report["status"] == "empty" or collect_report["total"] == 0:
        print_status("无子Agent任务可抽检", "WARN")
        return {"status": "no_tasks", "checked": 0, "passed": 0, "falsified": 0, "falsification_list": []}

    # 从 collect 报告中找到"通过"的项目
    tasks = _list_tasks()
    passed_tasks = [t for t in tasks if t.get("status") == "success"]

    if not passed_tasks:
        print_status("无通过项目需要抽检", "INFO")
        return {"status": "all_passed", "checked": 0, "passed": 0, "falsified": 0, "falsification_list": []}

    print(f"\n{'═' * 60}")
    print(format_step(f'Phase 4 抽检 — 主Agent独立重验 {len(passed_tasks)} 个"通过"项目'))
    print(f"{'═' * 60}")
    print()
    print_status("抽检目的: 防子Agent谎报 — 主Agent独立 verify-build 验证", "INFO")
    print()

    # 逐项抽检
    falsification_list = []
    checked_count = 0
    passed_count = 0

    for t in passed_tasks:
        proj = t.get("project", "?")
        ver = t.get("version", "?")
        sub_gates = t.get("quality", {}).get("gates", {})
        task_id = t.get("task_id", "")[:16]

        print(f"\n{'─' * 50}")
        print(f"  🔍 抽检: {proj} v{ver}  (task_id: {task_id})")
        print(f"  {'─' * 50}")

        # 子Agent自报结果
        sub_status_str = "  ".join(
            f"{gk}:{icons.get(sub_gates.get(gk,'?'),'?')}"
            for gk in ["G0", "G1", "G2", "G3", "G4", "G5", "G6"]
        )
        print(f"  子Agent自报: {sub_status_str}")

        # 主Agent独立验证 — 调用 verify-run
        try:
            from .registry import _resolve_project_path
            from .verify_core import run_verify

            proj_path = _resolve_project_path(proj)
            ver_path = os.path.join(proj_path, ver)
            manifest_path = os.path.join(ver_path, "manifest.yaml")

            if not os.path.exists(manifest_path):
                print_status(f"  ⏭️ 项目未注册, 跳过", "WARN")
                continue

            manifest = load_yaml(manifest_path)
            actual_results = run_verify(proj, ver, ver_path, manifest, check_g5=True)

            # 主Agent验证结果图表化
            actual_gates_flat = {}
            for gk, gv in actual_results.items():
                actual_gates_flat[gk] = gv.get("status", "?") if isinstance(gv, dict) else gv

            actual_status_str = "  ".join(
                f"{gk}:{icons.get(actual_gates_flat.get(gk,'?'),'?')}"
                for gk in ["G0", "G1", "G2", "G3", "G4", "G5", "G6"]
            )
            print(f"  主Agent验证: {actual_status_str}")

            # 更新 manifest 质量门禁
            manifest["quality_gates"] = actual_gates_flat
            manifest["quality_gates_detail"] = actual_results
            manifest["last_verified_at"] = timestamp()
            save_yaml(manifest_path, manifest)

            checked_count += 1

            # 对比: 发现谎报？
            falsified_gates = []
            for gk in ["G0", "G1", "G2", "G3", "G4", "G5", "G6"]:
                sub = sub_gates.get(gk, "?")
                actual = actual_gates_flat.get(gk, "?")
                if sub == "pass" and actual == "fail":
                    falsified_gates.append(gk)

            if falsified_gates:
                falsified_count = len(falsified_gates)
                print_status(
                    f"  ❌ 发现 {falsified_count} 项谎报: {', '.join(falsified_gates)}",
                    "ERROR",
                )
                print_status(
                    f"  子Agent报 pass, 主Agent验 fail → 判定谎报",
                    "ERROR",
                )

                # 注入谎报记录到 notes.md
                _inject_falsification_notes(ver_path, proj, sub_gates, actual_results)

                falsification_list.append({
                    "project": proj,
                    "version": ver,
                    "task_id": task_id,
                    "falsified_gates": falsified_gates,
                    "notes_path": os.path.join(ver_path, "notes.md"),
                    "rework_cmd": f"cjc-run.py verify-build {proj} {ver} --rework=3",
                })

                # 自动执行打回
                if auto_falsification:
                    print_status(f"  自动触发打回: {proj} v{ver}", "INFO")
            else:
                all_actual_pass = all(
                    actual_gates_flat.get(gk, "fail") == "pass"
                    for gk in ["G0", "G1", "G2", "G4", "G5"]
                )
                if all_actual_pass:
                    print_status(f"  ✅ 抽检通过 — 主Agent验证与子Agent自报一致", "OK")
                    passed_count += 1
                else:
                    # 子Agent报 fail 主Agent也验 fail — 非谎报, 已在 Phase 3 标记打回
                    print_status(f"  ⬚ 主Agent验证与子Agent自报一致 (均未通过)", "INFO")

        except Exception as e:
            log_json("spot_check_error", {
                "project": proj, "version": ver, "error": str(e),
            })
            print_status(f"  ⚠️ 抽检异常: {e}", "WARN")

    # 汇总抽检报告
    print(f"\n{'═' * 60}")
    print(f"  Phase 4 抽检报告")
    print(f"{'═' * 60}")
    print(f"  抽检项目: {checked_count}")
    print(f"  ✅ 通过: {passed_count}")
    print(f"  ❌ 发现谎报: {len(falsification_list)}")
    print()

    if falsification_list:
        print(f"  📋 谎报清单:")
        for f in falsification_list:
            print(f"    ❌ {f['project']} v{f['version']}")
            print(f"       谎报门禁: {', '.join(f['falsified_gates'])}")
            print(f"       打回命令: `{f['rework_cmd']}`")
            print(f"       抽检记录: {f['notes_path']}")
        print()

        if auto_falsification:
            print(f"  🔄 自动执行打回重做:")
            for f in falsification_list:
                print(f"    {f['rework_cmd']}")
    else:
        print(f"  ✅ 未发现谎报，所有子Agent自报可信")
        print()

    print(f"  💡 抽检结论: ")
    if falsification_list:
        print(f"     发现 {len(falsification_list)} 项谎报 → 执行打回重做 (Phase 5)")
    elif checked_count > 0:
        print(f"     全部可信 → 进入合规检查 (Phase 6)")
    else:
        print(f"     无可抽检项目")

    # 保存抽检报告
    report_lines = [
        "# Phase 4 抽检报告 — 主Agent独立验证",
        "",
        f"**生成时间**: {timestamp()}",
        f"",
        f"## 汇总",
        f"",
        f"| 指标 | 数值 |",
        f"|------|------|",
        f"| 抽检项目数 | {checked_count} |",
        f"| ✅ 通过 | {passed_count} |",
        f"| ❌ 谎报 | {len(falsification_list)} |",
        f"",
    ]
    if falsification_list:
        report_lines += [
            f"## 谎报详情",
            f"",
            f"| 项目 | 版本 | 谎报门禁 | 打回命令 |",
            f"|------|------|---------|---------|",
        ]
        for f in falsification_list:
            report_lines.append(
                f"| {f['project']} | {f['version']} | "
                f"{', '.join(f['falsified_gates'])} | `{f['rework_cmd']}` |"
            )
    else:
        report_lines.append(f"## 结论")
        report_lines.append(f"")
        report_lines.append(f"未发现谎报，所有子Agent自报结果可信。")

    report_lines += [
        "",
        "---",
        f"*由主Agent于 {timestamp()} 执行 Phase 4 抽检*",
    ]
    report_text = "\n".join(report_lines)
    report_path = os.path.join(
        _TASKS_DIR,
        f"_spot_check_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
    )
    save_text(report_path, report_text)
    print(f"\n  抽检报告: {report_path}")

    return {
        "status": "completed",
        "checked": checked_count,
        "passed": passed_count,
        "falsified": len(falsification_list),
        "falsification_list": falsification_list,
        "spot_check_report": report_path,
    }
