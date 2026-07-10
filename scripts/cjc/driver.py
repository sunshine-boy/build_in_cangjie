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
import tempfile
import tarfile

from .config import BUILD_STEPS, BUILD_CONTEXT_DIR, ARCHIVES_DIR, PROJECT_ROOT
from .config import CJPM_CMD, CJC_CMD, CJFMT_CMD, CJLINT_CMD, CJCOV_CMD
from .utils import format_step, print_status, print_handoff, timestamp, log_json
from .io_helpers import save_build_context, load_build_context, load_yaml, save_yaml, save_text, load_text
from .cmd import run_cmd
from .security import _safe_extractall
from .registry import _resolve_project_path

# 拆分自本模块的子模块 (driver.py 保留为入口与步骤注册中心)
from .cache import (compute_src_hash, step_incremental_hash,
                    check_step_incremental, save_step_incremental,
                    check_cache, save_cache)
from .parallel import (run_parallel_group, execute_step_safe,
                       _PARALLEL_GROUPS)
from .plugin_loader import discover_plugins
from .event_bus import bus as _event_bus
from .build_state import transition as _transition, BuildState as _BuildState


# ================================================================
#  步骤注册表 — 替换大型 if-elif 链，支持按 step_key 自动分发
# ================================================================

_STEP_HANDLERS = {}  # {step_key: handler_fn}


# ================================================================
#  向后兼容说明
#  - 此前此处保留了 10 个 _xxx = xxx 别名 (P3-4 过渡期)
#  - 随着 steps/ 子包 + kg_index 拆分的完成，别名已移除
#  - 测试代码若需导入这些函数，请从 cjc.cache / cjc.parallel 直接导入
# ================================================================


def _discover_plugins():
    """向后兼容包装: 调用 plugin_loader.discover_plugins 并注入 _STEP_HANDLERS"""
    return discover_plugins(_STEP_HANDLERS)


def step(step_key: str) -> None:
    """装饰器: 将函数注册为管线步骤处理器

    冲突检测: 同一 step_key 重复注册时 raise RuntimeError, 防静默覆盖
    (D1 设计模式合规性修复: 装饰器副作用式注册无冲突告警是潜在 bug)
    """
    def decorator(fn):
        _register_step(step_key, fn)
        return fn
    return decorator


def _register_step(step_key: str, handler_fn) -> None:
    """显式注册步骤处理器 (P2-c Registry 显式入口)

    step() 装饰器的副作用式注册靠 import 触发, 时序耦合隐性。本函数提供
    显式入口供测试/插件注入, 降低时序耦合 — 装饰器内部转调本函数。

    Args:
        step_key: 步骤键 (如 "Step4" 或测试用 "Test:Foo")
        handler_fn: 处理器函数 signature(ctx) -> None
    Raises:
        RuntimeError: 同 key 重复注册 (防静默覆盖, 与装饰器同守卫)
    """
    if step_key in _STEP_HANDLERS:
        raise RuntimeError(
            f"步骤 {step_key} 已注册为 {_STEP_HANDLERS[step_key].__name__}, "
            f"无法覆盖为 {handler_fn.__name__}"
        )
    _STEP_HANDLERS[step_key] = handler_fn


def _execute_step(step_key: str, ctx: dict) -> None:
    """执行单个构建步骤 (通过注册表分发)

    Registry 合规性 (P0-a 设计模式修复):
        handler 缺失时 raise LookupError, 不静默 WARN 跳过。
        静默降级会让"Registry 未加载 / step_key 笔误"伪成功通过构建,
        是装饰器注册式 Registry 的隐性 bug — 必须 fail-fast。
    """
    if not _STEP_HANDLERS:
        raise LookupError(
            "步骤注册表为空 — steps 子包未加载或插件发现未执行。"
            "请在调度前调用 from . import steps 或 cmd_build 入口触发加载。"
        )
    handler = _STEP_HANDLERS.get(step_key)
    if handler is None:
        raise LookupError(
            f"未知步骤: {step_key} — 未在 _STEP_HANDLERS 注册。"
            f"已注册步骤: {sorted(_STEP_HANDLERS.keys())[:10]}..."
        )
    handler(ctx)
    return True


# ================================================================
#  管线入口
# ================================================================

def cmd_build(args: list) -> None:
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

    # ─── HarmonyOS 项目自动适配（确保 ctx.src_dir 正确, 即使 --resume-from 跳过 Step1）───
    if ctx["ver_path"] and os.path.isdir(ctx["ver_path"]):
        try:
            from .harmonyos_adapter import auto_adapt
            from .io_helpers import save_yaml
            adapt_result = auto_adapt(
                ctx["ver_path"], ctx["project_id"], ctx["version"],
                ctx["manifest"], save_manifest=save_yaml,
            )
            if adapt_result.get("adapted"):
                new_src = adapt_result.get("src_dir")
                if new_src and new_src != ctx["src_dir"]:
                    print_status(f"HarmonyOS 仓颉源码目录: {new_src}", "INFO")
                    ctx["src_dir"] = new_src
                    ctx["manifest"]["build_config"]["src_dir"] = new_src
        except Exception as e:
            # 非阻塞: 适配失败不影响标准流程
            pass

    # 步骤列表
    step_keys = list(BUILD_STEPS.keys())

    # 显式触发 steps 子包加载 (Registry 合规性 P0-a)
    #   from . import steps 在模块末尾已执行过, 但若本函数被独立调用
    #   (例如测试只 import driver 而未 import steps) 注册表会为空,
    #   下游 _execute_step 会 fail-fast 而非静默降级。
    from . import steps as _steps_pkg  # noqa: F401 — 触发 @step 装饰器注册

    # 自动发现外部插件
    _discover_plugins()
    step_keys = list(BUILD_STEPS.keys())  # 刷新 (可能新增插件步骤)

    # Registry 入口断言: steps 必须已注册 (P0-a 设计模式合规性)
    if not _STEP_HANDLERS:
        raise RuntimeError(
            "步骤注册表为空 — steps 子包加载失败。"
            "请检查 scripts/cjc/steps/__init__.py 是否可正常 import。"
        )
    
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
    
    _transition(manifest, _BuildState.BUILDING)
    save_yaml(manifest_path, manifest)
    save_build_context(project_id, version, CURRENT_STEP=step_keys[start_idx])
    _event_bus.publish("build_start", {
        "project_id": project_id, "version": version,
        "total_steps": len(step_keys), "resume_from": resume_from,
    })
    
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
            _event_bus.publish("step_start", {"step": "parallel", "group": parallel_group, "project_id": ctx["project_id"]})
            group_start = time.time()
            
            results = run_parallel_group(parallel_group, ctx, _execute_step)
            failed = [k for k, r in results.items() if not r["ok"]]
            
            elapsed = time.time() - group_start
            log_json("step_end", {"step": "parallel", "duration_ms": int(elapsed * 1000), "failed": len(failed)})
            _event_bus.publish("step_end", {"step": "parallel", "duration_ms": int(elapsed * 1000), "failed": len(failed), "project_id": ctx["project_id"]})
            
            for k in parallel_group:
                save_build_context(ctx["project_id"], ctx["version"], CURRENT_STEP=k, LAST_STEP_TIME=timestamp())
            
            idx += len(parallel_group)
            ctx["src_dir"] = ctx["manifest"].get("build_config", {}).get("src_dir", ctx["src_dir"])
            continue
        
        # — 缓存检查 (Step4 build) —
        if step_key == "Step4" and not resume_from:
            cache = check_cache(ctx["project_id"], ctx["version"], ctx["src_dir"])
            if cache:
                print_status(f"缓存命中 (src_hash: {cache['src_hash'][:12]}...)，跳过构建", "INFO")
                _transition(ctx["manifest"], _BuildState.SUCCESS)
                ctx["manifest"]["build_cache"] = {"cached_at": cache["cached_at"]}
                save_yaml(ctx["manifest_path"], ctx["manifest"])
                log_json("metric", {"metric": "cache_hit", "step": "Step4"})
                idx += 1
                continue
        
        # — 单步骤执行 —
        step_name = BUILD_STEPS[step_key]
        
        # 增量构建: 跳过未变更的步骤
        if not resume_from and check_step_incremental(step_key, ctx["src_dir"], ctx["project_id"], ctx["version"]):
            print(format_step(f"{step_key}: {step_name} (⏭ 增量跳过)"))
            log_json("metric", {"metric": "incremental_skip", "step": step_key})
            save_build_context(ctx["project_id"], ctx["version"], CURRENT_STEP=step_key, LAST_STEP_TIME=timestamp())
            idx += 1
            continue
        
        print(format_step(f"{step_key}: {step_name}"))
        log_json("step_start", {"step": step_key, "name": step_name})
        _event_bus.publish("step_start", {"step": step_key, "name": step_name, "project_id": ctx["project_id"], "version": ctx["version"]})
        step_start = time.time()
        
        try:
            _execute_step(step_key, ctx)
        except SystemExit:
            raise
        except Exception as e:
            print_handoff(ctx["project_id"], ctx["version"], step_key, str(e))
            _transition(ctx["manifest"], _BuildState.FAILED)
            save_yaml(ctx["manifest_path"], ctx["manifest"])
            save_build_context(ctx["project_id"], ctx["version"], CURRENT_STEP=step_key, LAST_ERROR=str(e))
            log_json("error", {"step": step_key, "error": str(e)})
            _event_bus.publish("step_error", {"step": step_key, "error": str(e), "project_id": ctx["project_id"], "version": ctx["version"]})
            sys.exit(1)
        
        elapsed = time.time() - step_start
        ctx["step_durations"][step_key] = elapsed
        log_json("step_end", {"step": step_key, "duration_ms": int(elapsed * 1000)})
        _event_bus.publish("step_end", {"step": step_key, "duration_ms": int(elapsed * 1000), "project_id": ctx["project_id"], "version": ctx["version"]})
        
        # 保存增量构建标记
        save_step_incremental(step_key, ctx["src_dir"], ctx["project_id"], ctx["version"])
        save_build_context(ctx["project_id"], ctx["version"], CURRENT_STEP=step_key, LAST_STEP_TIME=timestamp())
        ctx["src_dir"] = ctx["manifest"].get("build_config", {}).get("src_dir", ctx["src_dir"])
        idx += 1
    
    # 保存构建缓存
    try:
        save_cache(ctx["project_id"], ctx["version"], ctx["src_dir"], ctx)
    except Exception as e:
        log_json("error", {"phase": "post_build", "action": "save_cache", "error": str(e)})
        print_status(f"构建缓存保存失败 (不影响产物): {e}", "WARN")

    # State 模式合规收尾: 全步骤成功走完 → BUILDING 转 SUCCESS
    # 此前漏写, build_status 傅留 BUILDING, finish.py 读 manifest 误判未完成。
    # 走 transition() 守卫而非直写, 与 cmd_build 启动时 transition(BUILDING) 对称。
    _transition(ctx["manifest"], _BuildState.SUCCESS)
    save_yaml(ctx["manifest_path"], ctx["manifest"])

    total_elapsed = time.time() - ctx["start_time"]
    print(f"\n{'═' * 60}")
    print(f"  ✅ 构建管线完成 ({len(step_keys)} 步, {total_elapsed:.1f}s)")
    print(f"{'═' * 60}")
    log_json("metric", {"metric": "build_total", "value": total_elapsed, "unit": "seconds"})
    _event_bus.publish("build_end", {
        "project_id": ctx["project_id"], "version": ctx["version"],
        "total_steps": len(step_keys), "duration_seconds": total_elapsed,
        "status": ctx["manifest"].get("build_status", "unknown"),
    })
    
    # 记录构建耗时数据
    try:
        from .build_metrics import record_build
        record_build(ctx["project_id"], ctx["version"], ctx["step_durations"], total_elapsed)
    except Exception as e:
        log_json("error", {"phase": "post_build", "action": "record_metrics", "error": str(e)})
        print_status(f"构建耗时记录失败 (不影响产物): {e}", "WARN")


# 步骤处理器已拆分至 steps/ 子包 (G1 拆分)
# 通过 from .steps import * 自动注册 @step 装饰器
from . import steps
