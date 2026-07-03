"""
cjc/driver.py - 10 步仓颉构建管线驱动引擎
===========================================

核心构建流程：
  Step 1   → 项目注册与源码获取 (git clone / check)
  Step 2   → 依赖解析与安装 (cjpm.toml 分析 + 拓扑排序)
  Step 2.5 → 预构建风险扫描 (仓颉版本/FFI 库/stdx 兼容/跨平台)
  Step 3   → 环境配置 (CC/CXX/交叉编译参数)
  Step 4   → cjpm build 编译 (记录错误到知识图谱)
  Step 5   → cjpm test 测试
  Step 6   → cjfmt + cjlint 检查
  Step 7   → cjcov 覆盖率
  Step 8   → 打包归档 (cjpm publish 或 tar.gz)
  Step 9   → 部署验证
  Step 10  → 收尾与质量门禁 (G0-G4)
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
    
    print(f"\n{'=' * 60}")
    print(f"  build_in_cangjie — 10 步构建管线")
    print(f"{'=' * 60}")
    print(f"  项目: {project_id}")
    print(f"  版本: {version}")
    if resume_from:
        print(f"  从 {resume_from} 恢复")
    print(f"{'=' * 60}")
    
    # 确定起始步骤
    steps = list(BUILD_STEPS.keys())
    start_idx = 0
    if resume_from:
        for i, s in enumerate(steps):
            if s == resume_from:
                start_idx = i
                break
    
    # 更新状态
    manifest["build_status"] = "building"
    save_yaml(manifest_path, manifest)
    save_build_context(project_id, version, CURRENT_STEP=f"Step{start_idx + 1}")
    
    # === 逐步骤执行 ===
    for idx in range(start_idx, len(steps)):
        step_key = steps[idx]
        step_name = BUILD_STEPS[step_key]
        step_num = idx + 1
        
        print(format_step(f"Step {step_num}: {step_name}"))
        
        try:
            result = _execute_step(step_num, project_id, version, project_path,
                                   ver_path, manifest, src_dir, repo_url, work_dir)
        except Exception as e:
            print_handoff(project_id, version, step_num, str(e))
            manifest["build_status"] = "failed"
            save_yaml(manifest_path, manifest)
            save_build_context(project_id, version, CURRENT_STEP=f"Step{step_num}", LAST_ERROR=str(e))
            sys.exit(1)
    
    print(f"\n{'═' * 60}")
    print(f"  ✅ 10 步构建管线完成")
    print(f"{'═' * 60}")


def _execute_step(step_num, project_id, version, project_path, ver_path,
                  manifest, src_dir, repo_url, work_dir):
    """执行单个构建步骤"""
    
    # Step 1: 项目注册与源码获取
    if step_num == 1:
        print_status("检查项目注册状态...", "INFO")
        
        if not os.path.exists(ver_path):
            print_status("项目未注册，请先运行 cjc-run.py init", "ERROR")
            sys.exit(1)
        
        # 如果有 repo_url，尝试获取源码
        if repo_url:
            clone_dir = os.path.join(ver_path, "src")
            if not os.path.exists(clone_dir):
                print_status(f"克隆源码: {repo_url}", "STEP")
                result = run_cmd(f"git clone {repo_url} {clone_dir}")
                if result["success"]:
                    print_status("源码获取完成", "OK")
                    manifest["build_config"]["src_dir"] = clone_dir
                    # 更新 src_dir 引用
                    src_dir = clone_dir
                else:
                    print_status(f"克隆失败: {result['stderr']}", "WARN")
            else:
                print_status("源码目录已存在，执行 git pull", "INFO")
                run_cmd(f"git -C {clone_dir} pull")
        
        # 备份源码（供后续补丁管线使用）
        if src_dir and os.path.isdir(src_dir):
            print_status("备份源码（补丁管线准备）...", "INFO")
            try:
                from .patch_pipeline import backup_source
                backup_source(src_dir, project_path, version)
                print_status("源码备份完成", "OK")
            except Exception as e:
                print_status(f"源码备份失败: {e} (非阻塞)", "WARN")
        
        # 注入 CangjieSkills 上下文（如已同步）
        try:
            from .skills_manager import inject_skills_to_project
            inject_skills_to_project(project_id, version, step_name="Step1")
        except ImportError:
            pass
        
        print_status("项目注册信息确认完成", "OK")
    
    # Step 2: 依赖解析
    elif step_num == 2:
        print_status("解析 cjpm.toml 依赖...", "STEP")
        
        # 尝试找 cjpm.toml
        # 搜索 cjpm.toml: 检查多级目录以支持多模块项目
        check_dirs = [src_dir, ver_path, os.getcwd()]
        cjpm_toml = None
        for d in check_dirs:
            if d and os.path.exists(os.path.join(d, "cjpm.toml")):
                cjpm_toml = os.path.join(d, "cjpm.toml")
                break
        # 如果没找到, 递归搜索 src/ 子目录
        if not cjpm_toml and src_dir and os.path.isdir(src_dir):
            for root, dirs, files in os.walk(src_dir):
                if "cjpm.toml" in files:
                    cjpm_toml = os.path.join(root, "cjpm.toml")
                    break
        
        if not cjpm_toml:
            print_status("未找到 cjpm.toml，跳过依赖解析", "WARN")
            return
        
        # 运行 cjpm check
        result = run_cmd(f"{CJPM_CMD} check", cwd=os.path.dirname(cjpm_toml))
        if result["success"]:
            print_status("依赖状态正常", "OK")
        else:
            print_status("依赖可能存在问题:", "WARN")
            if result["stderr"]:
                print(f"     {result['stderr'][:200]}")
            
            # 尝试 cjpm update
            result2 = run_cmd(f"{CJPM_CMD} update", cwd=os.path.dirname(cjpm_toml))
            if result2["success"]:
                print_status("依赖更新完成", "OK")
            else:
                print_handoff(project_id, version, step_num, "依赖解析失败",
                             deps=["检查 cjpm.toml 配置"])
                sys.exit(1)
    
    # Step 2.5: 预构建风险扫描
    elif step_num == 3:
        # Step 2.5 在 BUILD_STEPS 中就是第三个键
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
            print_handoff(project_id, version, step_num,
                         f"预扫描发现 {len(errors)} 个严重问题",
                         deps=[e["rule"] for e in errors])
            sys.exit(1)
        
        if not warnings and not errors:
            print_status("预扫描通过，无风险发现", "OK")
    
    # Step 3: 环境配置
    elif step_num == 4:
        # Step 3 是第四个键
        print_status("配置构建环境...", "STEP")
        
        platform = sys.platform
        print_status(f"检测平台: {platform}", "INFO")
        
        # 设置基本环境变量建议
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
    
    # Step 4: cjpm build
    elif step_num == 5:
        build_dir = src_dir or ver_path
        # 检查目录下是否有 cjpm.toml; 没有则找子目录
        if not os.path.exists(os.path.join(build_dir, "cjpm.toml")) and os.path.isdir(build_dir):
            for root, dirs, files in os.walk(build_dir):
                if "cjpm.toml" in files:
                    build_dir = root
                    break
        print_status(f"执行 cjpm build... (目录: {build_dir})", "STEP")
        
        # 注入对应步骤的 CangjieSkills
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
            
            # 使用增强版引擎 v2（含 RAG CangjieCorpus 兜底）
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
            
            print_handoff(project_id, version, step_num, 
                         f"编译失败: {error_msg[:200]}")
            sys.exit(1)
    
    # Step 5: cjpm test
    elif step_num == 6:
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
    
    # Step 6: cjfmt + cjlint
    elif step_num == 7:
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
    
    # Step 7: cjcov
    elif step_num == 8:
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
    
    # Step 8: 打包
    elif step_num == 9:
        from .package_builder import build_package
        result = build_package(project_id, version, ver_path, manifest, src_dir)
        if not result:
            print_handoff(project_id, version, step_num, "打包失败")
            sys.exit(1)
    
    # Step 9: 部署验证
    elif step_num == 10:
        # Step 9
        print_status("模拟部署验证...", "STEP")
        packaging_dir = os.path.join(ver_path, "packaging")
        
        if os.path.exists(packaging_dir):
            archives = [f for f in os.listdir(packaging_dir) if f.endswith(".tar.gz")]
            if archives:
                print_status(f"打包产物: {archives[0]}", "INFO")
                print_status("部署验证: 请手动解压并测试运行", "INFO")
            else:
                print_status("未找到打包产物，请检查 Step 8", "WARN")
        else:
            print_status("未找到打包目录", "WARN")
    
    # Step 10: 收尾
    elif step_num == 11:
        # Step 10
        from .finish import run_finish
        run_finish(project_id, version, ver_path, manifest)
    
    # 更新构建上下文
    save_build_context(project_id, version, 
                      CURRENT_STEP=f"Step{step_num + 1}",
                      LAST_STEP_TIME=timestamp())
    
    return True
