"""cjc/verify_cli.py — G0-G5 质量门禁 CLI 入口 (拆分阶段3: 自 verify.py 拆出)

机械拆分自 verify.py L306-414 (cmd_verify_build)。
下游 `from cjc.verify import cmd_verify_build` (cjc-run.py) 经壳 re-export 透传不变。
依赖 verify_core 的 run_verify/_should_rework/_get_failed_gates/_inject_rework_notes。
"""
import os
import sys

from .config import QUALITY_GATES, ARCHIVES_DIR
from .utils import print_status, format_step, timestamp
from .io_helpers import load_yaml, save_yaml
from .verify_core import run_verify, _should_rework, _get_failed_gates, _inject_rework_notes


def cmd_verify_build(args: list) -> None:
    """CLI 入口: cjc-run.py verify-build <project_id> [version] [--rework=N] [--skip-g5]

    参数:
      --rework=N   门禁失败时自动打回重试，最多 N 次
      --skip-g5    跳过 G5 功能完备性检查（dispatch collect 汇总时使用）
    门禁: G0-G6 (G6 API 覆盖与测试映射由 verify_core 自动执行)
    """
    if not args:
        print("用法: cjc-run.py verify-build <project_id> [version] [--rework=N] [--skip-g5]")
        sys.exit(1)

    project_id = args[0]
    version = "latest"
    max_rework = 0
    check_g5 = True

    for a in args[1:]:
        if a.startswith("--rework="):
            max_rework = int(a.split("=", 1)[1])
        elif a == "--skip-g5":
            check_g5 = False
        elif not a.startswith("--"):
            version = a

    from .registry import _resolve_project_path
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)

    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        print_status("项目未注册", "ERROR")
        sys.exit(1)

    manifest = load_yaml(manifest_path)

    # ─── 执行门禁验证（含自动重试） ────────────────────────────
    rework_count = 0
    all_results = None

    while rework_count <= max_rework:
        if rework_count > 0:
            print(f"\n  🔄 第 {rework_count}/{max_rework} 次重试 {'='*30}")

        print(format_step(f"G0-G5 质量门禁验证 (retry {rework_count}/{max_rework})"))
        results = run_verify(project_id, version, ver_path, manifest, check_g5=check_g5)

        # 更新 manifest
        manifest["quality_gates"] = {k: v.get("status") if isinstance(v, dict) else v
                                    for k, v in results.items()}
        manifest["quality_gates_detail"] = results
        manifest["last_verified_at"] = timestamp()
        manifest["rework_count"] = rework_count
        save_yaml(manifest_path, manifest)

        all_results = results

        # 汇总
        print(f"\n{'─' * 40}")
        print("  质量门禁汇总:")
        all_pass = True
        for gate, desc in QUALITY_GATES.items():
            if gate not in results:
                continue
            raw = results.get(gate, {})
            if isinstance(raw, dict):
                status = raw.get("status", "pending")
            else:
                status = raw
            icon = {"pass": "✅", "fail": "❌", "partial": "🟡",
                    "pending": "⬚", "skipped": "⏭️"}.get(status, "⬚")
            print(f"    {icon} {gate}: {desc} — {status}")
            if status == "fail":
                all_pass = False
        print(f"{'─' * 40}")

        # 判定是否需要打回
        if _should_rework(results):
            failed_gates = _get_failed_gates(results)
            reasons = "; ".join(f"{g}={s}" for g, s in failed_gates)

            if rework_count < max_rework:
                # 打回重做的标记
                print(f"\n  ❌ 门禁未通过: {reasons}")
                print(f"  🔄 自动打回重做 ({rework_count+1}/{max_rework})...")
                _inject_rework_notes(ver_path, "G0-G5", reasons)

                # 打回后重新触发 build
                from .driver import cmd_build
                cmd_build([project_id, version])

                rework_count += 1
                continue
            else:
                # 已达最大重试次数
                print(f"\n  ❌ 门禁未通过: {reasons}")
                print(f"  ⛔ 已达最大重试次数 ({max_rework})，打回由主Agent裁决")
                print(f"  💡 手动命令: cjc-run.py build {project_id} {version} && cjc-run.py verify-build {project_id} {version}")
                _inject_rework_notes(ver_path, "G0-G5", f"重试{max_rework}次后仍失败: {reasons}")
                sys.exit(1)
        else:
            if rework_count > 0:
                print(f"\n  ✅ 第 {rework_count} 次重试后全部门禁通过")
            else:
                print(f"\n  ✅ 全部门禁通过")
            print(f"  收尾: cjc-run.py finish {project_id} {version} success")
            sys.exit(0)

    # 正常情况下不会到达这里
    sys.exit(0 if all_pass else 1)
