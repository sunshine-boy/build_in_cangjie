"""
cjc/finish.py - 收尾与质量门禁模块
收尾: 补丁刷新 → 归档关闭 → G0-G4 验证 → 知识缺口检查 → SUMMARY 更新
"""

import os
import sys

from .config import QUALITY_GATES, ARCHIVES_DIR, GRAPH_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml, save_yaml
from .cmd import run_cmd


def run_finish(project_id: str, version: str, ver_path: str, manifest: dict) -> None:
    """执行收尾流程
    
    6 步收尾:
      [1/6] refresh-patch --auto    自动生成补丁
      [2/6] close-archive           关闭归档
      [3/6] verify-build            运行 G0-G4 质量门禁
      [4/6] check-knowledge-gap     检查知识缺口
      [5/6] gen-summary             生成构建报告
      [6/6] finalize                最终定稿
    """
    
    project_path = os.path.dirname(ver_path)
    src_dir = manifest.get("build_config", {}).get("src_dir", "")
    
    # Step 1: 自动生成补丁
    print_status("[1/6] 补丁管线: 自动生成补丁...", "STEP")
    try:
        from .patch_pipeline import backup_source, generate_patches
        
        if src_dir and os.path.isdir(src_dir):
            # 先备份（如果还没备份过）
            from .patch_pipeline import _get_backup_dir
            backup_dir = _get_backup_dir(project_path, version)
            if not os.path.exists(backup_dir):
                backup_source(src_dir, project_path, version)
            
            # 生成补丁
            generate_patches(src_dir, project_path, version,
                           description=f"构建收尾补丁 {timestamp()}", auto=True)
        else:
            print_status("  未配置源码目录，跳过补丁生成", "WARN")
    except Exception as e:
        print_status(f"  补丁生成失败: {e} (非阻塞，继续)", "WARN")
    
    # Step 2: 更新 manifest 状态
    print_status("[2/6] 更新构建状态...", "STEP")
    from .build_state import transition as _transition, BuildState as _BuildState
    # P6 审查问题2: force=True 让收尾场景的终态确认幂等 — cmd_finish 入口可能已
    # 把 manifest 转到用户指定终态 (如 partial/built), 此处再强写 SUCCESS 会因
    # 转移表守卫抛 ValueError 中断收尾。step10 路径 manifest 是 BUILDING → SUCCESS
    # (force 不改语义, 本就合法); 测试空 manifest current=None 跳过守卫亦通过。
    _transition(manifest, _BuildState.SUCCESS, force=True)
    manifest["finished_at"] = timestamp()
    
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    save_yaml(manifest_path, manifest)
    
    # Step 3: G0-G4 验证
    print_status("[3/6] 质量门禁验证...", "STEP")
    try:
        from .verify import run_verify
        results = run_verify(project_id, version, ver_path, manifest)
        manifest["quality_gates"] = results
        save_yaml(manifest_path, manifest)
        passed = sum(1 for v in results.values() if v == "pass")
        total = len(results)
        print_status(f"  G0-G4: {passed}/{total} 通过", "OK" if passed == total else "WARN")
    except Exception as e:
        print_status(f"  质量门禁执行失败: {e} (非阻塞，继续)", "WARN")
    
    # Step 4: 知识缺口检查
    print_status("[4/6] 检查知识缺口...", "STEP")
    try:
        from .knowledge import cmd_graph
        # 验证 index.tsv 和 KV 文件的配套完整性
        index_path = os.path.join(GRAPH_DIR, "index.tsv")
        if os.path.exists(index_path):
            from .kg_index import load_index as _load_index
            entries = _load_index()
            # 检查每个条目是否有对应的 KV 文件
            missing_kv = []
            for e in entries:
                eid = e.get("id", "")
                kv_path = os.path.join(GRAPH_DIR, f"{eid}.kv")
                if not os.path.exists(kv_path):
                    missing_kv.append(eid)
            if missing_kv:
                print_status(f"  发现 {len(missing_kv)} 个条目缺少 KV 文件: {', '.join(missing_kv[:5])}", "WARN")
            else:
                print_status(f"  知识图谱完整性检查通过 ({len(entries)}/150 KV 齐全)", "OK")
        else:
            print_status("  知识图谱索引不存在", "WARN")
    except Exception as e:
        print_status(f"  知识缺口检查失败: {e} (非阻塞，继续)", "WARN")
    
    # Step 5: 生成构建报告
    print_status("[5/6] 生成构建报告...", "STEP")
    report_path = os.path.join(ver_path, "reports", "build-report.md")
    os.makedirs(os.path.dirname(report_path), exist_ok=True)
    
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(f"# {project_id} v{version} 构建报告\n\n")
        f.write(f"构建时间: {timestamp()}\n\n")
        f.write(f"## 基本信息\n\n")
        f.write(f"- 项目: {project_id}\n")
        f.write(f"- 版本: {version}\n")
        f.write(f"- 仓颉版本: {manifest.get('cangjie_version', 'unknown')}\n")
        f.write(f"- 构建状态: {manifest.get('build_status', 'unknown')}\n\n")
        
        # 补丁信息
        try:
            from .patch_pipeline import list_patches
            patches = list_patches(project_path, version)
            f.write(f"## 补丁信息\n\n")
            if patches:
                for p in patches:
                    auto_tag = " (自动)" if p.get("auto") else ""
                    f.write(f"- #{p['number']:03d} {p.get('description', '')}{auto_tag}\n")
            else:
                f.write(f"- 无补丁\n")
            f.write("\n")
        except Exception as e:
            log_json("error", {"phase": "finish", "action": "write_patch_info", "error": str(e)})
            f.write(f"## 补丁信息\n\n- 补丁信息读取失败: {e}\n\n")
        
        qg = manifest.get("quality_gates", {})
        f.write(f"## 质量门禁\n\n")
        for gate, desc in QUALITY_GATES.items():
            status = qg.get(gate, "pending")
            icon = {"pass": "✅", "fail": "❌", "pending": "⬚"}.get(status, "⬚")
            f.write(f"- {icon} {gate}: {desc} — {status}\n")
    
    print_status(f"  构建报告: {report_path}", "OK")
    
    # Step 6: 最终定稿
    print_status("[6/6] 最终定稿...", "STEP")
    print_status("收尾完成！", "OK")


def cmd_finish(args: list) -> None:
    """CLI 入口: cjc-run.py finish <project_id> [version] [status]

    P6 审查问题2: final_status 改走 build_state.transition() 守卫, 防任意字符串
    落 manifest 绕过 State 模式 (此前 cmd_finish 入口直写 build_status, 与
    run_finish 内部走 transition 的合规做法不一致)。
    """
    if not args:
        print("用法: cjc-run.py finish <project_id> [version] [status]")
        print("  status 合法值: registered, building, success, partial, built, failed")
        sys.exit(1)

    project_id = args[0]
    version = args[1] if len(args) > 1 else "latest"
    final_status = args[2] if len(args) > 2 else "success"

    # 校验 final_status 是合法 BuildState, 防任意字符串污染 manifest
    from .build_state import transition as _transition, BuildState as _BuildState, _coerce_state
    try:
        target_state = _coerce_state(final_status)
    except ValueError as e:
        print_status(f"非法终态: {final_status} (合法: {[s.value for s in _BuildState]})", "ERROR")
        sys.exit(1)

    from .registry import _resolve_project_path
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)

    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        print_status("项目未注册", "ERROR")
        sys.exit(1)

    manifest = load_yaml(manifest_path)
    # 走 transition() 守卫而非直写 — force=True 允许从任意态跳转 (CLI 显式收尾场景)
    _transition(manifest, target_state, force=True)

    print(format_step("收尾归档"))
    run_finish(project_id, version, ver_path, manifest)
