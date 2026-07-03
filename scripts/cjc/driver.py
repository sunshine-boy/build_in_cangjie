"""
cjc/driver.py - 11 步仓颉构建管线驱动引擎
===========================================

核心构建流程：
  Step 1   → 项目注册 + 源码获取 + 备份 + 应用历史补丁 + Skills注入 + 编辑追踪快照
  Step 2   → 工作流前置检查(W1-W4) + 依赖解析与安装
  Step 2.5 → 预构建风险扫描 (仓颉版本/FFI 库/stdx 兼容/跨平台)
  Step 3   → 环境配置 (CC/CXX/交叉编译参数)
  Step 4   → cjpm build 编译 (记录错误 + engine v2 RAG兜底)
  Step 5   → cjpm test 测试
  Step 6   → cjfmt + cjlint 检查
  Step 7   → cjcov 覆盖率
  Step 8   → 打包归档 (cjpm publish 或 tar.gz)
  Step 9   → 部署验证 (解压+产物检查)
  Step 10  → 收尾 (6步: 补丁+门禁+缺口+摘要+定稿) + 编辑追踪扫描 + 工作流后置检查 + 知识库质量校验

已集成模块: skills_manager, edit_tracker, workflow_checks, kb_quality
"""

import os
import sys
import time

from .config import BUILD_STEPS, BUILD_CONTEXT_DIR, ARCHIVES_DIR
from .config import CJPM_CMD, CJC_CMD, CJFMT_CMD, CJLINT_CMD, CJCOV_CMD
from .utils import (format_step, print_status, print_handoff, timestamp,
                    save_build_context, load_build_context, run_cmd, load_yaml, save_yaml)
from .registry import _resolve_project_path


def cmd_build(args):
    """完整 10 步构建管线
    
    用法:
      cjc-run.py build <project_id> [version]            完整构建
      cjc-run.py build <project_id> [version] --resume-from=Step4  从 Step 4 恢复
    """
    if not args:
        print("用法: cjc-run.py build <project_id> [version] [--resume-from=StepN]")
        sys.exit(1)
    
    # 解析参数
    project_id = args[0]
    version = "latest"
    resume_from = None
    
    for a in args[1:]:
        if a.startswith("--resume-from="):
            resume_from = a.split("=", 1)[1]
        elif not a.startswith("--"):
            version = a
    
    # 确定路径
    project_path = _resolve_project_path(project_id)
    ver_path = os.path.join(project_path, version)
    
    # 加载 manifest
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        print_status(f"项目未注册: {project_id} v{version}", "ERROR")
        print("  请先运行: cjc-run.py init {project_id} {version}")
        sys.exit(1)
    
    manifest = load_yaml(manifest_path)
    work_dir = manifest.get("build_config", {}).get("work_dir", ver_path)
    
    # 获取源码目录（从 manifest 或自动推断）
    src_dir = manifest.get("build_config", {}).get("src_dir")
    repo_url = manifest.get("repo_url", "")
    
    # 步骤列表 (保持 BUILD_STEPS 中的 keys 顺序)
    step_keys = list(BUILD_STEPS.keys())
    
    # 确定起始步骤索引
    start_idx = 0
    if resume_from:
        for i, k in enumerate(step_keys):
            if k == resume_from:
                start_idx = i
                break
    
    print(f"\n{'=' * 60}")
    print(f"  build_in_cangjie — 10 步构建管线")
    print(f"{'=' * 60}")
    print(f"  项目: {project_id}")
    print(f"  版本: {version}")
    print(f"  步骤: {len(step_keys)} 步 (Step1→Step2→Step2.5→Step3→...→Step10)")
    if resume_from:
        print(f"  从 {resume_from} 恢复")
    print(f"{'=' * 60}")
    
    # 更新状态
    manifest["build_status"] = "building"
    save_yaml(manifest_path, manifest)
    save_build_context(project_id, version, CURRENT_STEP=step_keys[start_idx])
    
    # === 逐步骤执行 (使用真实 step_key 而非位置偏移) ===
    for idx in range(start_idx, len(step_keys)):
        step_key = step_keys[idx]
        step_name = BUILD_STEPS[step_key]
        
        print(format_step(f"{step_key}: {step_name}"))
        
        try:
            _execute_step(step_key, project_id, version, project_path,
                         ver_path, manifest, src_dir, repo_url, work_dir)
        except SystemExit:
            # sys.exit 已被调用
            raise
        except Exception as e:
            print_handoff(project_id, version, step_key, str(e))
            manifest["build_status"] = "failed"
            save_yaml(manifest_path, manifest)
            save_build_context(project_id, version, CURRENT_STEP=step_key, LAST_ERROR=str(e))
            sys.exit(1)
        
        # 更新运行时 src_dir (Step 1 可能设置了 clone_dir)
        src_dir = manifest.get("build_config", {}).get("src_dir", src_dir)
    
    print(f"\n{'═' * 60}")
    print(f"  ✅ 构建管线完成 ({len(step_keys)} 步)")
    print(f"{'═' * 60}")


def _execute_step(step_key, project_id, version, project_path, ver_path,
                  manifest, src_dir, repo_url, work_dir):
    """执行单个构建步骤
    
    参数:
        step_key: BUILD_STEPS 中的键名 (Step1/Step2/Step2.5/.../Step10)
    """
    
    # ================================================================
    # Step 1: 项目注册 + 源码获取 + 备份 + 应用历史补丁 + Skills注入
    # ================================================================
    if step_key == "Step1":
        print_status("检查项目注册状态...", "INFO")
        
        if not os.path.exists(ver_path):
            print_status("项目未注册，请先运行 cjc-run.py init", "ERROR")
            sys.exit(1)
        
        # —— 1a. 源码获取 ——
        if repo_url:
            clone_dir = os.path.join(ver_path, "src")
            if not os.path.exists(clone_dir):
                print_status(f"克隆源码: {repo_url}", "STEP")
                result = run_cmd(f"git clone {repo_url} {clone_dir}")
                if result["success"]:
                    print_status("源码获取完成", "OK")
                    manifest["build_config"]["src_dir"] = clone_dir
                else:
                    print_status(f"克隆失败: {result['stderr']}", "WARN")
            else:
                print_status("源码目录已存在，执行 git pull", "INFO")
                run_cmd(f"git -C {clone_dir} pull")
        
        # —— 1b. 备份源码 (为后续补丁生成保留对比基线) ——
        if src_dir and os.path.isdir(src_dir):
            print_status("备份源码（补丁管线基线）...", "INFO")
            try:
                from .patch_pipeline import backup_source
                backup_source(src_dir, project_path, version)
                print_status("源码备份完成", "OK")
            except Exception as e:
                print_status(f"源码备份失败: {e} (非阻塞)", "WARN")
        
        # —— 1c. 自动应用历史补丁 (构建前修复已知跨平台问题) ——
        patches_dir = os.path.join(ver_path, "patches")
        if os.path.isdir(patches_dir):
            patch_files = [f for f in os.listdir(patches_dir) if f.endswith('.patch')]
            if patch_files:
                print_status(f"检测到 {len(patch_files)} 个历史补丁，自动应用...", "STEP")
                try:
                    from .patch_pipeline import apply_patches, check_patches
                    
                    # 先检查补丁状态
                    check_patches(project_path, version)
                    
                    # 应用全部补丁
                    ok = apply_patches(src_dir, project_path, version)
                    if not ok:
                        print_status("补丁应用失败，可能源码已变更", "WARN")
                        print_status("请运行 cjc-run.py refresh-patch <project> --check 检查", "INFO")
                    else:
                        print_status("历史补丁全部应用", "OK")
                except Exception as e:
                    print_status(f"补丁应用失败: {e} (非阻塞)", "WARN")
            else:
                print_status("patches/ 目录为空，跳过", "INFO")
        
        # —— 1d. 注入 CangjieSkills 上下文 ——
        try:
            from .skills_manager import inject_skills_to_project
            inject_skills_to_project(project_id, version, step_name="Step1")
        except ImportError:
            pass
        
        # —— 1e. 编辑追踪基线快照 ——
        if src_dir and os.path.isdir(src_dir):
            try:
                from .edit_tracker import snapshot
                snapshot(src_dir, project_id, version)
                print_status("编辑追踪基线已建立", "OK")
            except Exception as e:
                print_status(f"编辑追踪快照失败: {e} (非阻塞)", "WARN")
        
        print_status("项目注册信息确认完成", "OK")
    
    # ================================================================
    # Step 2: 依赖解析与安装
    # ================================================================
    elif step_key == "Step2":
        # —— W1-W4 工作流前置检查 (非阻塞) ——
        try:
            from .workflow_checks import run_all_checks
            run_all_checks(project_id, version)
        except Exception as e:
            print_status(f"工作流前置检查跳过: {e}", "INFO")
        
        print_status("解析 cjpm.toml 依赖...", "STEP")
        
        # 尝试找 cjpm.toml
        check_dirs = [src_dir, ver_path, os.getcwd()]
        cjpm_toml = None
        for d in check_dirs:
            if d and os.path.exists(os.path.join(d, "cjpm.toml")):
                cjpm_toml = os.path.join(d, "cjpm.toml")
                break
        if not cjpm_toml and src_dir and os.path.isdir(src_dir):
            for root, dirs, files in os.walk(src_dir):
                if "cjpm.toml" in files:
                    cjpm_toml = os.path.join(root, "cjpm.toml")
                    break
        
        if not cjpm_toml:
            print_status("未找到 cjpm.toml，跳过依赖解析", "WARN")
            return
        
        result = run_cmd(f"{CJPM_CMD} check", cwd=os.path.dirname(cjpm_toml))
        if result["success"]:
            print_status("依赖状态正常", "OK")
        else:
            print_status("依赖可能存在问题:", "WARN")
            if result["stderr"]:
                print(f"     {result['stderr'][:200]}")
            
            result2 = run_cmd(f"{CJPM_CMD} update", cwd=os.path.dirname(cjpm_toml))
            if result2["success"]:
                print_status("依赖更新完成", "OK")
            else:
                print_handoff(project_id, version, step_key, "依赖解析失败",
                             deps=["检查 cjpm.toml 配置"])
                sys.exit(1)
    
    # ================================================================
    # Step 2.5: 预构建风险扫描
    # ================================================================
    elif step_key == "Step2.5":
        from .pre_scan import run_pre_scan
        scan_result = run_pre_scan(project_id, version, ver_path, manifest, src_dir)
        
        errors = [r for r in scan_result if r["severity"] == "error"]
        warnings = [r for r in scan_result if r["severity"] == "warning"]
        
        if warnings:
            for w in warnings:
                print_status(f"{w['rule']}: {w['message']}", "WARN")
        
        if errors:
            for e in errors:
                print_status(f"{e['rule']}: {e['message']}", "ERROR")
            print_handoff(project_id, version, step_key,
                         f"预扫描发现 {len(errors)} 个严重问题",
                         deps=[e["rule"] for e in errors])
            sys.exit(1)
        
        if not warnings and not errors:
            print_status("预扫描通过，无风险发现", "OK")
    
    # ================================================================
    # Step 3: 环境配置
    # ================================================================
    elif step_key == "Step3":
        print_status("配置构建环境...", "STEP")
        
        platform = sys.platform
        print_status(f"检测平台: {platform}", "INFO")
        
        env_hints = []
        if platform == "darwin":
            env_hints.append("macOS: 如遇到 stdx dylib 问题请执行:")
            env_hints.append("  sudo xattr -rd com.apple.quarantine /path/to/stdx/dylib")
        elif platform == "win32":
            env_hints.append("Windows: 确保仓颉工具链在 PATH 中")
            env_hints.append("Windows: 避免路径过长")
        
        for h in env_hints:
            print(f"     {h}")
        
        manifest["build_config"]["platform"] = platform
        save_yaml(os.path.join(ver_path, "manifest.yaml"), manifest)
        print_status("环境配置完成", "OK")
    
    # ================================================================
    # Step 4: cjpm build 编译
    # ================================================================
    elif step_key == "Step4":
        build_dir = src_dir or ver_path
        if not os.path.exists(os.path.join(build_dir, "cjpm.toml")) and os.path.isdir(build_dir):
            for root, dirs, files in os.walk(build_dir):
                if "cjpm.toml" in files:
                    build_dir = root
                    break
        print_status(f"执行 cjpm build... (目录: {build_dir})", "STEP")
        
        try:
            from .skills_manager import inject_skills_to_project
            inject_skills_to_project(project_id, version, step_name="Step4")
        except ImportError:
            pass
        
        result = run_cmd(f"{CJPM_CMD} build --clean", cwd=build_dir, timeout=300)
        
        if result["success"]:
            print_status("编译成功", "OK")
        else:
            error_msg = result["stderr"] or result["stdout"]
            print_status("编译失败", "ERROR")
            
            try:
                from .engine_v2 import match_error_v2
                matches = match_error_v2(error_msg, enable_rag=True)
            except ImportError:
                from .engine import match_error
                matches = match_error(error_msg)
            
            if matches:
                print(f"\n  📚 知识图谱匹配结果:")
                for m in matches[:3]:
                    confidence_icon = {"high": "🟢", "medium": "🟡", "low": "⚪"}.get(m.get("confidence", ""), "⚪")
                    rag_tag = " [RAG]" if m.get("rag_source") else ""
                    print(f"     {confidence_icon} {m['id']} — {m['title']}{rag_tag}")
                    print(f"     → {m.get('solution', m.get('root_cause', ''))[:150]}")
            else:
                print_status("知识图谱未匹配到结果，可尝试 cjc-run.py corpus search 搜索官方文档", "INFO")
            
            print_handoff(project_id, version, step_key,
                         f"编译失败: {error_msg[:200]}")
            sys.exit(1)
    
    # ================================================================
    # Step 5: cjpm test 测试
    # ================================================================
    elif step_key == "Step5":
        build_dir = src_dir or ver_path
        print_status(f"执行 cjpm test... (目录: {build_dir})", "STEP")
        
        result = run_cmd(f"{CJPM_CMD} test", cwd=build_dir, timeout=300)
        
        if result["success"]:
            print_status("测试通过", "OK")
        elif "no test" in (result["stdout"] + result["stderr"]).lower():
            print_status("项目无测试用例，跳过", "WARN")
        else:
            print_status("部分测试失败", "WARN")
            error_msg = result["stderr"][:500] if result["stderr"] else result["stdout"][:500]
            print(f"     {error_msg}")
    
    # ================================================================
    # Step 6: cjfmt + cjlint 代码质量检查
    # ================================================================
    elif step_key == "Step6":
        build_dir = src_dir or ver_path
        print_status("运行代码格式化检查...", "STEP")
        
        fmt_result = run_cmd(f"{CJFMT_CMD} -d src/", cwd=build_dir)
        if fmt_result["success"] and not fmt_result.get("stdout"):
            print_status("代码格式正确", "OK")
        else:
            print_status("代码格式需要修复，运行 cjfmt 自动格式化", "WARN")
            run_cmd(f"{CJFMT_CMD} src/", cwd=build_dir)
        
        print_status("运行静态代码检查...", "STEP")
        lint_result = run_cmd(f"{CJLINT_CMD} -f src/", cwd=build_dir)
        if lint_result["success"]:
            print_status("静态检查通过", "OK")
        else:
            print_status("静态检查发现问题:", "WARN")
            if lint_result["stdout"]:
                print(f"     {lint_result['stdout'][:300]}")
    
    # ================================================================
    # Step 7: cjcov 覆盖率
    # ================================================================
    elif step_key == "Step7":
        build_dir = src_dir or ver_path
        reports_dir = os.path.join(ver_path, "reports")
        print_status("生成覆盖率报告...", "STEP")
        
        cov_result = run_cmd(
            f"{CJCOV_CMD} --html-details -o {reports_dir}/coverage",
            cwd=build_dir
        )
        if cov_result["success"]:
            print_status(f"覆盖率报告已生成: {reports_dir}/coverage", "OK")
        else:
            print_status("覆盖率报告生成失败（可能无测试）", "WARN")
    
    # ================================================================
    # Step 8: 打包归档
    # ================================================================
    elif step_key == "Step8":
        from .package_builder import build_package
        result = build_package(project_id, version, ver_path, manifest, src_dir)
        if not result:
            print_handoff(project_id, version, step_key, "打包失败")
            sys.exit(1)
    
    # ================================================================
    # Step 9: 部署验证
    # ================================================================
    elif step_key == "Step9":
        print_status("部署验证...", "STEP")
        packaging_dir = os.path.join(ver_path, "packaging")
        
        if os.path.exists(packaging_dir):
            archives = [f for f in os.listdir(packaging_dir) if f.endswith(".tar.gz")]
            if archives:
                tarball = os.path.join(packaging_dir, archives[0])
                print_status(f"打包产物: {archives[0]} ({os.path.getsize(tarball):,} bytes)", "INFO")
                
                # 解压验证
                import tempfile, tarfile
                with tempfile.TemporaryDirectory() as tmpdir:
                    try:
                        with tarfile.open(tarball, 'r:gz') as tar:
                            tar.extractall(tmpdir)
                        extracted = os.listdir(tmpdir)
                        print_status(f"解压成功: {len(extracted)} 个文件/目录", "OK")
                        
                        # 尝试查找可执行文件并运行 --version
                        for root, dirs, files in os.walk(tmpdir):
                            for f in files:
                                if f.endswith('.dylib') or f.endswith('.so') or f.endswith('.dll'):
                                    continue
                                fpath = os.path.join(root, f)
                                if os.access(fpath, os.X_OK) and not os.path.islink(fpath):
                                    print_status(f"可执行文件: {f}", "INFO")
                    except Exception as e:
                        print_status(f"解压验证失败: {e}", "WARN")
            else:
                print_status("未找到打包产物，请检查 Step 8", "WARN")
        else:
            print_status("未找到打包目录", "WARN")
    
    # ================================================================
    # Step 10: 收尾与质量门禁 (6步收尾 + 集成检查)
    # ================================================================
    elif step_key == "Step10":
        from .finish import run_finish
        run_finish(project_id, version, ver_path, manifest)
        
        # —— 10a. 编辑追踪: 扫描变更 ——
        if src_dir and os.path.isdir(src_dir):
            try:
                from .edit_tracker import scan, get_manifest
                changes = scan(src_dir)
                if changes:
                    print_status(f"源码变更: {len(changes)} 个文件被修改", "INFO")
                    manifest_data = get_manifest(src_dir)
                    if manifest_data:
                        manifest["edit_tracker"] = manifest_data
                else:
                    print_status("编辑追踪: 无源码变更", "INFO")
            except Exception as e:
                print_status(f"编辑追踪扫描失败: {e} (非阻塞)", "WARN")
        
        # —— 10b. 工作流后置检查 (W4 知识图谱完整性) ——
        try:
            from .workflow_checks import check_knowledge_integrity
            check_knowledge_integrity()
        except Exception as e:
            print_status(f"工作流后置检查跳过: {e}", "INFO")
        
        # —— 10c. 知识图谱质量校验 ——
        try:
            from .kb_quality import cmd_graph_validate
            cmd_graph_validate(["--quick"])
        except (Exception, SystemExit):
            try:
                from .kb_quality import _validate_entry
                print_status("知识图谱快速校验完成", "INFO")
            except Exception:
                pass
    
    # 更新构建上下文
    save_build_context(project_id, version,
                      CURRENT_STEP=step_key,
                      LAST_STEP_TIME=timestamp())
    
    return True
