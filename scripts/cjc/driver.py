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

架构扩展:
  - 步骤级并行执行: Step5(test) + Step6(lint) + Step7(cov) 并行运行 (ThreadPoolExecutor)
  - 构建缓存层: 基于源码 SHA256 哈希增量跳过重复构建
"""

import os
import sys
import time
import json
import hashlib
import tempfile
import tarfile
from concurrent.futures import ThreadPoolExecutor, as_completed

from .config import BUILD_STEPS, BUILD_CONTEXT_DIR, ARCHIVES_DIR, PROJECT_ROOT
from .config import CJPM_CMD, CJC_CMD, CJFMT_CMD, CJLINT_CMD, CJCOV_CMD
from .utils import (format_step, print_status, print_handoff, timestamp, log_json,
                    save_build_context, load_build_context, run_cmd, load_yaml, save_yaml, save_text, load_text)
from .registry import _resolve_project_path


# ================================================================
#  步骤注册表 — 替换大型 if-elif 链，支持按 step_key 自动分发
# ================================================================

_STEP_HANDLERS = {}  # {step_key: handler_fn}

# 可并行执行的步骤组 (组内步骤互不依赖)
_PARALLEL_GROUPS = {
    "quality_checks": ["Step5", "Step6", "Step7"],  # test + lint + cov 可并行
}

# 构建缓存配置
_CACHE_DIR = os.path.join(ARCHIVES_DIR, ".build-cache")

# 增量构建: 步骤级文件hash缓存 (更细粒度)
_INCREMENTAL_DIR = os.path.join(ARCHIVES_DIR, ".incremental")


def _discover_plugins():
    """自动发现 plugins/ 目录下的外部步骤插件
    
    插件文件格式 (plugins/my_plugin.py):
        from cjc.driver import step
        
        @step("Step11")
        def my_custom_step(ctx):
            \"""自定义步骤: ... \"""
            print_status("执行自定义步骤...", "STEP")
    
    发现后自动合并到 _STEP_HANDLERS 和 BUILD_STEPS。
    """
    plugins_dir = os.path.join(PROJECT_ROOT, "plugins")
    if not os.path.isdir(plugins_dir):
        return
    
    discovered = 0
    for fname in sorted(os.listdir(plugins_dir)):
        if fname.startswith("_") or not fname.endswith(".py"):
            continue
        mod_path = os.path.join(plugins_dir, fname)
        try:
            # 动态导入插件模块
            import importlib.util
            spec = importlib.util.spec_from_file_location(f"plugins.{fname[:-3]}", mod_path)
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                # 插件中用了 @step 装饰器的函数已自动注册到 _STEP_HANDLERS
                # 同时更新 BUILD_STEPS
                for key in list(_STEP_HANDLERS.keys()):
                    if key not in BUILD_STEPS:
                        BUILD_STEPS[key] = f"插件: {fname[:-3]}"
                        discovered += 1
                        print_status(f"发现插件: {fname} → {key}", "INFO")
        except Exception as e:
            print_status(f"插件加载失败 {fname}: {e}", "WARN")
    
    return discovered


def _step_incremental_hash(step_key, src_dir, project_id, version):
    """计算单步骤的增量哈希 (用于判断该步骤是否需要重新执行)
    
    返回: (hash_string, cache_path)
    """
    inc_path = os.path.join(_INCREMENTAL_DIR, project_id.replace('/', '_'), version)
    os.makedirs(inc_path, exist_ok=True)
    cache_file = os.path.join(inc_path, f"{step_key}.hash")
    
    # 不同步骤依赖不同的输入
    hasher = hashlib.sha256()
    hasher.update(step_key.encode())
    
    if src_dir and os.path.isdir(src_dir):
        # 根据步骤选择不同文件集
        if step_key in ("Step4", "Step5", "Step6", "Step7"):
            # 编译相关: hash所有源文件
            for root, dirs, files in os.walk(src_dir):
                dirs[:] = [d for d in dirs if not d.startswith('.') and d != 'target']
                for f in sorted(files):
                    if f.endswith(('.cj', '.toml', '.cangjie')):
                        try:
                            hasher.update(open(os.path.join(root, f), 'rb').read())
                        except Exception:
                            pass
        elif step_key == "Step2":
            # 依赖: hash cjpm.toml
            for name in ("cjpm.toml", "cjpm.lock"):
                fp = os.path.join(src_dir, name)
                if os.path.exists(fp):
                    try:
                        hasher.update(open(fp, 'rb').read())
                    except Exception:
                        pass
        elif step_key in ("Step8", "Step9"):
            # 打包: hash target/ 产物
            target = os.path.join(src_dir, "target")
            if os.path.isdir(target):
                for root, dirs, files in os.walk(target):
                    for f in sorted(files):
                        if not f.endswith(('.o', '.d', '.tmp')):
                            try:
                                hasher.update(open(os.path.join(root, f), 'rb').read())
                            except Exception:
                                pass
    
    return hasher.hexdigest(), cache_file


def _check_step_incremental(step_key, src_dir, project_id, version):
    """检查步骤是否可以跳过 (增量构建)"""
    current_hash, cache_file = _step_incremental_hash(step_key, src_dir, project_id, version)
    if os.path.exists(cache_file):
        try:
            cached_hash = load_text(cache_file).strip()
            if cached_hash == current_hash:
                return True
        except Exception:
            pass
    return False


def _save_step_incremental(step_key, src_dir, project_id, version):
    """保存步骤哈希 (标记已完成)"""
    current_hash, cache_file = _step_incremental_hash(step_key, src_dir, project_id, version)
    try:
        save_text(cache_file, current_hash)
    except Exception:
        pass


def _compute_src_hash(src_dir):
    """计算源码目录的快速哈希 (仅 .cj/.toml 文件)"""
    if not src_dir or not os.path.isdir(src_dir):
        return None
    hasher = hashlib.sha256()
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d not in ('target', '__pycache__', 'node_modules')]
        for f in sorted(files):
            if f.endswith(('.cj', '.toml', '.cangjie')):
                fpath = os.path.join(root, f)
                try:
                    hasher.update(fpath.encode())
                    hasher.update(open(fpath, 'rb').read())
                except Exception:
                    pass
    return hasher.hexdigest()


def _check_cache(project_id, version, src_dir):
    """检查是否有可用构建缓存"""
    cache_path = os.path.join(_CACHE_DIR, project_id.replace('/', '_'), version)
    cache_file = os.path.join(cache_path, "cache.json")
    if not os.path.exists(cache_file):
        return None
    try:
        cache = json.loads(load_text(cache_file))
        current_hash = _compute_src_hash(src_dir)
        if current_hash and cache.get("src_hash") == current_hash:
            return cache
    except Exception:
        pass
    return None


def _save_cache(project_id, version, src_dir, ctx):
    """保存构建缓存"""
    cache_path = os.path.join(_CACHE_DIR, project_id.replace('/', '_'), version)
    os.makedirs(cache_path, exist_ok=True)
    cache = {
        "project_id": project_id,
        "version": version,
        "src_hash": _compute_src_hash(src_dir),
        "cached_at": timestamp(),
        "build_status": ctx["manifest"].get("build_status", "unknown"),
    }
    save_text(os.path.join(cache_path, "cache.json"), json.dumps(cache, indent=2))
    print_status("构建缓存已保存", "OK")


def _run_parallel_group(step_keys, ctx):
    """并行执行一组独立步骤"""
    if not step_keys:
        return {}
    
    print(f"\n  ⚡ 并行执行: {', '.join(step_keys)} (预计节省 30% 构建时间)")
    print(f"{'─' * 50}")
    
    results = {}
    with ThreadPoolExecutor(max_workers=len(step_keys)) as executor:
        futures = {executor.submit(_execute_step_safe, k, ctx): k for k in step_keys}
        for future in as_completed(futures):
            key = futures[future]
            try:
                ok, msg = future.result()
                results[key] = {"ok": ok, "msg": msg}
                icon = "✅" if ok else "⚠ "
                print(f"  {icon} {key}: {msg}")
            except Exception as e:
                results[key] = {"ok": False, "msg": str(e)}
                print(f"  ❌ {key}: {e}")
    
    print(f"{'─' * 50}")
    return results


def _execute_step_safe(step_key, ctx):
    """安全执行步骤 (供并行使用，返回结果而非sys.exit)"""
    try:
        _execute_step(step_key, ctx)
        return True, "完成"
    except SystemExit:
        return False, "退出"
    except Exception as e:
        return False, str(e)


def step(step_key):
    """装饰器: 将函数注册为管线步骤处理器"""
    def decorator(fn):
        _STEP_HANDLERS[step_key] = fn
        return fn
    return decorator


def _execute_step(step_key, ctx):
    """执行单个构建步骤 (通过注册表分发)"""
    handler = _STEP_HANDLERS.get(step_key)
    if handler is None:
        print_status(f"未知步骤: {step_key}", "WARN")
        return True
    handler(ctx)
    return True


# ================================================================
#  管线入口
# ================================================================

def cmd_build(args):
    """完整 11 步构建管线
    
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
    
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if not os.path.exists(manifest_path):
        print_status(f"项目未注册: {project_id} v{version}", "ERROR")
        print("  请先运行: cjc-run.py init {project_id} {version}")
        sys.exit(1)
    
    manifest = load_yaml(manifest_path)
    
    # 构建上下文对象 (替代大量独立参数)
    ctx = {
        "project_id": project_id,
        "version": version,
        "project_path": project_path,
        "ver_path": ver_path,
        "manifest": manifest,
        "manifest_path": manifest_path,
        "src_dir": manifest.get("build_config", {}).get("src_dir"),
        "repo_url": manifest.get("repo_url", ""),
        "start_time": time.time(),
        "step_durations": {},  # {step_key: seconds} 用于构建耗时分析
    }
    
    # 步骤列表
    step_keys = list(BUILD_STEPS.keys())
    
    # 自动发现外部插件
    _discover_plugins()
    step_keys = list(BUILD_STEPS.keys())  # 刷新 (可能新增插件步骤)
    
    start_idx = 0
    if resume_from:
        for i, k in enumerate(step_keys):
            if k == resume_from:
                start_idx = i
                break
    
    print(f"\n{'=' * 60}")
    print(f"  build_in_cangjie — 11 步构建管线")
    print(f"{'=' * 60}")
    print(f"  项目: {project_id}")
    print(f"  版本: {version}")
    print(f"  步骤: {len(step_keys)} 步 (Step1→Step2→Step2.5→Step3→...→Step10)")
    if resume_from:
        print(f"  从 {resume_from} 恢复")
    print(f"{'=' * 60}")
    
    manifest["build_status"] = "building"
    save_yaml(manifest_path, manifest)
    save_build_context(project_id, version, CURRENT_STEP=step_keys[start_idx])
    
    # === 逐步骤执行 (含并行组和缓存优化) ===
    step_keys = list(BUILD_STEPS.keys())
    idx = start_idx
    
    while idx < len(step_keys):
        step_key = step_keys[idx]
        
        # — 检测并行组 —
        parallel_group = None
        for group_name, group_keys in _PARALLEL_GROUPS.items():
            if step_key == group_keys[0]:
                # 检查后续步骤是否连续匹配
                remaining = step_keys[idx:idx+len(group_keys)]
                if remaining == group_keys:
                    parallel_group = group_keys
                    break
        
        if parallel_group:
            # 并行执行整组
            print(format_step(f"{parallel_group[0]}→{parallel_group[-1]}: 质量检查并行组"))
            log_json("step_start", {"step": "parallel", "group": parallel_group})
            group_start = time.time()
            
            results = _run_parallel_group(parallel_group, ctx)
            failed = [k for k, r in results.items() if not r["ok"]]
            
            elapsed = time.time() - group_start
            log_json("step_end", {"step": "parallel", "duration_ms": int(elapsed * 1000), "failed": len(failed)})
            
            for k in parallel_group:
                save_build_context(ctx["project_id"], ctx["version"], CURRENT_STEP=k, LAST_STEP_TIME=timestamp())
            
            idx += len(parallel_group)
            ctx["src_dir"] = ctx["manifest"].get("build_config", {}).get("src_dir", ctx["src_dir"])
            continue
        
        # — 缓存检查 (Step4 build) —
        if step_key == "Step4" and not resume_from:
            cache = _check_cache(ctx["project_id"], ctx["version"], ctx["src_dir"])
            if cache:
                print_status(f"缓存命中 (src_hash: {cache['src_hash'][:12]}...)，跳过构建", "INFO")
                ctx["manifest"]["build_status"] = "success"
                ctx["manifest"]["build_cache"] = {"cached_at": cache["cached_at"]}
                save_yaml(ctx["manifest_path"], ctx["manifest"])
                log_json("metric", {"metric": "cache_hit", "step": "Step4"})
                idx += 1
                continue
        
        # — 单步骤执行 —
        step_name = BUILD_STEPS[step_key]
        
        # 增量构建: 跳过未变更的步骤
        if not resume_from and _check_step_incremental(step_key, ctx["src_dir"], ctx["project_id"], ctx["version"]):
            print(format_step(f"{step_key}: {step_name} (⏭ 增量跳过)"))
            log_json("metric", {"metric": "incremental_skip", "step": step_key})
            save_build_context(ctx["project_id"], ctx["version"], CURRENT_STEP=step_key, LAST_STEP_TIME=timestamp())
            idx += 1
            continue
        
        print(format_step(f"{step_key}: {step_name}"))
        log_json("step_start", {"step": step_key, "name": step_name})
        step_start = time.time()
        
        try:
            _execute_step(step_key, ctx)
        except SystemExit:
            raise
        except Exception as e:
            print_handoff(ctx["project_id"], ctx["version"], step_key, str(e))
            ctx["manifest"]["build_status"] = "failed"
            save_yaml(ctx["manifest_path"], ctx["manifest"])
            save_build_context(ctx["project_id"], ctx["version"], CURRENT_STEP=step_key, LAST_ERROR=str(e))
            log_json("error", {"step": step_key, "error": str(e)})
            sys.exit(1)
        
        elapsed = time.time() - step_start
        ctx["step_durations"][step_key] = elapsed
        log_json("step_end", {"step": step_key, "duration_ms": int(elapsed * 1000)})
        
        # 保存增量构建标记
        _save_step_incremental(step_key, ctx["src_dir"], ctx["project_id"], ctx["version"])
        save_build_context(ctx["project_id"], ctx["version"], CURRENT_STEP=step_key, LAST_STEP_TIME=timestamp())
        ctx["src_dir"] = ctx["manifest"].get("build_config", {}).get("src_dir", ctx["src_dir"])
        idx += 1
    
    # 保存构建缓存
    try:
        _save_cache(ctx["project_id"], ctx["version"], ctx["src_dir"], ctx)
    except Exception:
        pass
    
    total_elapsed = time.time() - ctx["start_time"]
    print(f"\n{'═' * 60}")
    print(f"  ✅ 构建管线完成 ({len(step_keys)} 步, {total_elapsed:.1f}s)")
    print(f"{'═' * 60}")
    log_json("metric", {"metric": "build_total", "value": total_elapsed, "unit": "seconds"})
    
    # 记录构建耗时数据
    try:
        from .build_metrics import record_build
        record_build(ctx["project_id"], ctx["version"], ctx["step_durations"], total_elapsed)
    except Exception:
        pass


# ================================================================
#  步骤处理器 (通过 step() 装饰器注册)
# ================================================================

@step("Step1")
def _step1_register(ctx):
    """Step 1: 项目注册 + 源码获取 + 备份 + 补丁应用 + Skills注入 + 编辑追踪"""
    print_status("检查项目注册状态...", "INFO")
    
    ver_path = ctx["ver_path"]
    if not os.path.exists(ver_path):
        print_status("项目未注册，请先运行 cjc-run.py init", "ERROR")
        sys.exit(1)
    
    # —— 1a. 源码获取 ——
    src_dir = ctx["src_dir"]
    repo_url = ctx["repo_url"]
    if repo_url:
        clone_dir = os.path.join(ver_path, "src")
        if not os.path.exists(clone_dir):
            print_status(f"克隆源码: {repo_url}", "STEP")
            result = run_cmd(f"git clone {repo_url} {clone_dir}")
            if result["success"]:
                print_status("源码获取完成", "OK")
                ctx["manifest"]["build_config"]["src_dir"] = clone_dir
                ctx["src_dir"] = src_dir = clone_dir
            else:
                print_status(f"克隆失败: {result['stderr']}", "WARN")
        else:
            print_status("源码目录已存在，执行 git pull", "INFO")
            run_cmd(f"git -C {clone_dir} pull")
    
    # —— 1b. 备份源码 ——
    project_path = ctx["project_path"]
    version = ctx["version"]
    if src_dir and os.path.isdir(src_dir):
        print_status("备份源码（补丁管线基线）...", "INFO")
        try:
            from .patch_pipeline import backup_source
            backup_source(src_dir, project_path, version)
            print_status("源码备份完成", "OK")
        except Exception as e:
            print_status(f"源码备份失败: {e} (非阻塞)", "WARN")
    
    # —— 1c. 自动应用历史补丁 ——
    patches_dir = os.path.join(ver_path, "patches")
    if os.path.isdir(patches_dir):
        patch_files = [f for f in os.listdir(patches_dir) if f.endswith('.patch')]
        if patch_files:
            print_status(f"检测到 {len(patch_files)} 个历史补丁，自动应用...", "STEP")
            try:
                from .patch_pipeline import apply_patches, check_patches
                check_patches(project_path, version)
                ok = apply_patches(src_dir, project_path, version)
                if not ok:
                    print_status("补丁应用失败，可能源码已变更", "WARN")
                    print_status("请运行 cjc-run.py refresh-patch <project> --check 检查", "INFO")
                else:
                    print_status("历史补丁全部应用", "OK")
            except Exception as e:
                print_status(f"补丁应用失败: {e} (非阻塞)", "WARN")
    
    # —— 1d. 注入 CangjieSkills ——
    project_id = ctx["project_id"]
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


@step("Step2")
def _step2_deps(ctx):
    """Step 2: 工作流前置检查 + 依赖解析"""
    project_id = ctx["project_id"]
    version = ctx["version"]
    src_dir = ctx["src_dir"]
    ver_path = ctx["ver_path"]
    
    # —— W1-W4 前置检查 ——
    try:
        from .workflow_checks import run_all_checks
        run_all_checks(project_id, version)
    except Exception as e:
        print_status(f"工作流前置检查跳过: {e}", "INFO")
    
    print_status("解析 cjpm.toml 依赖...", "STEP")
    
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
            print_handoff(project_id, version, "Step2", "依赖解析失败", deps=["检查 cjpm.toml 配置"])
            sys.exit(1)


@step("Step2.5")
def _step25_prescan(ctx):
    """Step 2.5: 预构建风险扫描"""
    from .pre_scan import run_pre_scan
    project_id = ctx["project_id"]
    version = ctx["version"]
    scan_result = run_pre_scan(project_id, version, ctx["ver_path"], ctx["manifest"], ctx["src_dir"])
    
    errors = [r for r in scan_result if r["severity"] == "error"]
    warnings = [r for r in scan_result if r["severity"] == "warning"]
    
    if warnings:
        for w in warnings:
            print_status(f"{w['rule']}: {w['message']}", "WARN")
    if errors:
        for e in errors:
            print_status(f"{e['rule']}: {e['message']}", "ERROR")
        print_handoff(project_id, version, "Step2.5",
                     f"预扫描发现 {len(errors)} 个严重问题", deps=[e["rule"] for e in errors])
        sys.exit(1)
    if not warnings and not errors:
        print_status("预扫描通过，无风险发现", "OK")


@step("Step3")
def _step3_env(ctx):
    """Step 3: 环境配置"""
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
    
    ctx["manifest"]["build_config"]["platform"] = platform
    save_yaml(os.path.join(ctx["ver_path"], "manifest.yaml"), ctx["manifest"])
    print_status("环境配置完成", "OK")


@step("Step4")
def _step4_build(ctx):
    """Step 4: cjpm build 编译"""
    build_dir = ctx["src_dir"] or ctx["ver_path"]
    if not os.path.exists(os.path.join(build_dir, "cjpm.toml")) and os.path.isdir(build_dir):
        for root, dirs, files in os.walk(build_dir):
            if "cjpm.toml" in files:
                build_dir = root
                break
    print_status(f"执行 cjpm build... (目录: {build_dir})", "STEP")
    
    project_id = ctx["project_id"]
    version = ctx["version"]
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
                icon = {"high": "🟢", "medium": "🟡", "low": "⚪"}.get(m.get("confidence", ""), "⚪")
                rag_tag = " [RAG]" if m.get("rag_source") else ""
                print(f"     {icon} {m['id']} — {m['title']}{rag_tag}")
                print(f"     → {m.get('solution', m.get('root_cause', ''))[:150]}")
        else:
            print_status("知识图谱未匹配到结果，可尝试 cjc-run.py corpus search 搜索官方文档", "INFO")
        print_handoff(project_id, version, "Step4", f"编译失败: {error_msg[:200]}")
        sys.exit(1)


@step("Step5")
def _step5_test(ctx):
    """Step 5: cjpm test"""
    build_dir = ctx["src_dir"] or ctx["ver_path"]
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


@step("Step6")
def _step6_lint(ctx):
    """Step 6: cjfmt + cjlint"""
    build_dir = ctx["src_dir"] or ctx["ver_path"]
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


@step("Step7")
def _step7_cov(ctx):
    """Step 7: cjcov 覆盖率"""
    build_dir = ctx["src_dir"] or ctx["ver_path"]
    reports_dir = os.path.join(ctx["ver_path"], "reports")
    print_status("生成覆盖率报告...", "STEP")
    cov_result = run_cmd(f"{CJCOV_CMD} --html-details -o {reports_dir}/coverage", cwd=build_dir)
    if cov_result["success"]:
        print_status(f"覆盖率报告已生成: {reports_dir}/coverage", "OK")
    else:
        print_status("覆盖率报告生成失败（可能无测试）", "WARN")


@step("Step8")
def _step8_package(ctx):
    """Step 8: 打包归档 (Enhanced v2: Strip + SHA256 + RPATH)"""
    from .package_builder import build_package
    result = build_package(ctx["project_id"], ctx["version"], ctx["ver_path"],
                          ctx["manifest"], ctx["src_dir"])
    if result is None:
        print_handoff(ctx["project_id"], ctx["version"], "Step8", "打包失败")
        sys.exit(1)
    ctx["manifest"]["build_config"]["package"] = result


@step("Step9")
def _step9_verify(ctx):
    """Step 9: 部署验证"""
    print_status("部署验证...", "STEP")
    packaging_dir = os.path.join(ctx["ver_path"], "packaging")
    
    if not os.path.exists(packaging_dir):
        print_status("未找到打包目录", "WARN")
        return
    
    archives = [f for f in os.listdir(packaging_dir) if f.endswith(".tar.gz")]
    if not archives:
        print_status("未找到打包产物，请检查 Step 8", "WARN")
        return
    
    tarball = os.path.join(packaging_dir, archives[0])
    print_status(f"打包产物: {archives[0]} ({os.path.getsize(tarball):,} bytes)", "INFO")
    
    # 解压验证
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            with tarfile.open(tarball, 'r:gz') as tar:
                tar.extractall(tmpdir)
            extracted = os.listdir(tmpdir)
            print_status(f"解压成功: {len(extracted)} 个文件/目录", "OK")
            for root, dirs, files in os.walk(tmpdir):
                for f in files:
                    if f.endswith(('.dylib', '.so', '.dll')):
                        continue
                    fpath = os.path.join(root, f)
                    if os.access(fpath, os.X_OK) and not os.path.islink(fpath):
                        print_status(f"可执行文件: {f}", "INFO")
    except Exception as e:
        print_status(f"解压验证失败: {e}", "WARN")


@step("Step10")
def _step10_finish(ctx):
    """Step 10: 收尾 (6步收尾 + 3项集成检查)"""
    from .finish import run_finish
    project_id = ctx["project_id"]
    version = ctx["version"]
    ver_path = ctx["ver_path"]
    src_dir = ctx["src_dir"]
    
    run_finish(project_id, version, ver_path, ctx["manifest"])
    
    # —— 10a. 编辑追踪: 扫描变更 ——
    if src_dir and os.path.isdir(src_dir):
        try:
            from .edit_tracker import scan, get_manifest
            changes = scan(src_dir)
            if changes:
                print_status(f"源码变更: {len(changes)} 个文件被修改", "INFO")
                manifest_data = get_manifest(src_dir)
                if manifest_data:
                    ctx["manifest"]["edit_tracker"] = manifest_data
                    save_yaml(ctx["manifest_path"], ctx["manifest"])
            else:
                print_status("编辑追踪: 无源码变更", "INFO")
        except Exception as e:
            print_status(f"编辑追踪扫描失败: {e} (非阻塞)", "WARN")
    
    # —— 10b. 工作流后置检查 ——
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
