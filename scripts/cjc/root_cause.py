"""
cjc/root_cause.py — F2 构建失败根因分类器
==============================================
构建失败时自动分析根因: 基于失败步骤 + 错误消息 + 知识图谱匹配。

数据流:
  1. 构建失败 → 捕获 (step, error_msg, project_id)
  2. engine_v2 匹配知识图谱 → 获取候选条目
  3. 步骤+类别+置信度 → 根因分类
  4. 输出结构化根因报告

用法:
  cjc-run.py root-cause <project> [version]   分析最近一次构建失败
  cjc-run.py root-cause analyze <step> "<err>" 直接分析错误
"""

import os
import sys
import json
import re
from datetime import datetime, timezone
from collections import Counter

from .config import ARCHIVES_DIR, BUILD_CONTEXT_DIR, GRAPH_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml


# 步骤→根因类别映射
_STEP_ROOT_CAUSE = {
    "Step1":   "project_setup",
    "Step2":   "dependency",
    "Step2.5": "pre_scan",
    "Step3":   "environment",
    "Step4":   "compilation",
    "Step5":   "test_failure",
    "Step6":   "code_quality",
    "Step7":   "coverage",
    "Step8":   "packaging",
    "Step9":   "deployment",
    "Step10":  "finish",
}

# 错误关键词 → 根因子类
_ERROR_PATTERNS = [
    (r'unresolved\s+(reference|symbol|identifier)', 'missing_import'),
    (r'cannot\s+find\s+(module|package)', 'missing_module'),
    (r'type\s+mismatch', 'type_error'),
    (r'undefined\s+(symbol|reference|function)', 'undefined_symbol'),
    (r'no\s+(function|method|constructor)\s+named', 'missing_method'),
    (r'missing\s+(field|member)', 'missing_field'),
    (r'cyclic\s+dependency', 'cyclic_dep'),
    (r'duplicate\s+(definition|symbol)', 'duplicate_def'),
    (r'access\s+denied|visibility', 'access_control'),
    (r'package\s+\S+\s+not\s+found', 'package_not_found'),
    (r'version\s+conflict|incompatible\s+version', 'version_conflict'),
    (r'timeout|timed?\s*out', 'timeout'),
    (r'out\s+of\s+memory|OOM', 'oom'),
    (r'disk\s+space|no\s+space', 'disk_full'),
    (r'permission\s+denied', 'permission'),
    (r'network|connection\s+refused', 'network'),
]


def classify_error(error_msg: str, step=None) -> None:
    """对错误消息进行根因分类

    参数:
        error_msg: 编译/运行时错误消息
        step: 失败步骤 (如 Step4, Step5)

    返回:
        dict: {
            "primary": "compilation",      # 主类别
            "sub_class": "missing_import", # 子类
            "confidence": "high",          # high/medium/low
            "step_category": "build",      # 步骤类别
            "suggestions": [...],          # 修复建议
        }
    """
    error_lower = error_msg.lower()
    step_cat = _STEP_ROOT_CAUSE.get(step, "unknown")
    primary = step_cat

    # 匹配错误模式
    sub_class = None
    for pattern, cls in _ERROR_PATTERNS:
        if re.search(pattern, error_lower):
            sub_class = cls
            break

    # 如果没有匹配到模式, 但知道步骤, 用步骤推断
    if not sub_class:
        sub_class = step_cat

    # 置信度
    confidence = "high" if sub_class != step_cat else "medium"
    if not step and not sub_class:
        confidence = "low"

    # 修复建议
    suggestions = _get_suggestions(primary, sub_class)

    return {
        "primary": primary,
        "sub_class": sub_class or primary,
        "confidence": confidence,
        "step_category": step_cat,
        "suggestions": suggestions,
    }


def _get_suggestions(primary, sub_class):
    """根据根因类别给出修复建议"""
    suggestions = {
        "missing_import":      ["添加缺失的 use/import 语句",
                                "检查模块名拼写是否正确",
                                "确认依赖包是否在 cjpm.toml 中声明"],
        "missing_module":      ["确认模块路径是否正确",
                                "检查 cjpm.toml 中的依赖配置"],
        "type_error":          ["检查变量类型是否匹配函数签名",
                                "使用类型转换或显式注解"],
        "undefined_symbol":    ["确认符号是否已定义",
                                "检查拼写和大小写"],
        "missing_method":      ["检查方法名是否拼写正确",
                                "确认方法是否在正确的模块中"],
        "cyclic_dep":          ["重构模块依赖: 拆分循环引用",
                                "提取公共接口到新模块"],
        "compilation":         ["运行 cjc-run.py engine '<error>' 查询知识图谱",
                                "检查 cjpm.toml 的编译配置"],
        "dependency":          ["运行 cjpm update 更新依赖",
                                "检查版本兼容性"],
        "environment":         ["检查仓颉版本: cjc --version",
                                "检查 PATH 环境变量"],
        "test_failure":        ["检查测试用例断言",
                                "运行 cjc-run.py engine '<error>'"],
        "permission":          ["检查文件权限: chmod +x",
                                "以适当用户运行构建"],
        "timeout":             ["增加超时时间: cjc-run.py build --timeout=600",
                                "检查是否有死循环"],
    }
    return suggestions.get(sub_class or primary, ["查看构建日志获取详细信息"])


def analyze_failure(project_id: str, version="latest", error_msg=None, step=None) -> None:
    """分析构建失败的根因

    综合:
      1. 失败步骤 (step)
      2. 错误消息 (error_msg)
      3. 知识图谱匹配 (engine_v2)

    返回:
        dict: 完整的根因分析报告
    """
    result = {
        "project": project_id,
        "version": version,
        "analyzed_at": timestamp(),
    }

    # 1. 从 manifest 获取失败信息
    try:
        from .registry import _resolve_project_path
        pp = _resolve_project_path(project_id)
        if version == "latest":
            versions = [d for d in os.listdir(pp) if os.path.isdir(os.path.join(pp, d))]
            version = sorted(versions)[-1] if versions else "latest"
        ver_path = os.path.join(pp, version)
        manifest_path = os.path.join(ver_path, "manifest.yaml")
        if os.path.exists(manifest_path):
            manifest = load_yaml(manifest_path)
            if not error_msg:
                error_msg = manifest.get("build_config", {}).get("last_error", "")
            if not step:
                ctx_path = os.path.join(BUILD_CONTEXT_DIR,
                                        f".build-context-{project_id.replace('/', '-')}-{version}")
                if os.path.exists(ctx_path):
                    ctx = json.loads(open(ctx_path).read())
                    step = ctx.get("CURRENT_STEP", step)
        result["manifest_status"] = manifest.get("build_status", "unknown")
    except Exception as e:
        log_json("root_cause_warn", {"action": "load_manifest_ctx", "project": project_id, "error": str(e)})

    # 2. 分类错误
    if error_msg:
        result["classification"] = classify_error(error_msg, step)
    else:
        result["classification"] = {"primary": "unknown", "confidence": "low", "suggestions": ["无法获取错误消息"]}

    # 3. 知识图谱匹配 (如可用)
    result["kg_matches"] = []
    if error_msg:
        try:
            from .engine_core import match_error_v2
            matches = match_error_v2(error_msg, enable_rag=True)
            if matches:
                result["kg_matches"] = [{"id": m["id"], "title": m.get("title", ""),
                                          "confidence": m.get("confidence", "")}
                                         for m in matches[:3]]
            result["kg_hit"] = len(matches) > 0
        except (ImportError, OSError) as e:
            log_json("root_cause_warn", {"action": "kg_match", "project": result.get("project",""), "error": str(e)})
            result["kg_hit"] = False

    return result


def _cmd_root_cause_show(report):
    """显示根因分析报告"""
    cls = report.get("classification", {})
    print(f"\n  🔍 根因分析: {report['project']} v{report['version']}")
    print(f"  {'─' * 50}")
    print(f"  主类别:   {cls.get('primary', '?')}")
    print(f"  子类:     {cls.get('sub_class', '?')}")
    print(f"  置信度:   {cls.get('confidence', '?')}")
    print(f"  构建状态: {report.get('manifest_status', '?')}")

    if cls.get("suggestions"):
        print(f"\n  💡 修复建议:")
        for s in cls["suggestions"]:
            print(f"    · {s}")

    if report.get("kg_matches"):
        print(f"\n  📚 知识图谱匹配:")
        for m in report["kg_matches"]:
            icon = {"high": "🟢", "medium": "🟡", "low": "⚪"}.get(m.get("confidence", ""), "⚪")
            print(f"    {icon} {m['id']}: {m['title']}")

    log_json("root_cause", {"project": report["project"], "classification": cls})


def cmd_root_cause(args: list) -> None:
    """CLI: cjc-run.py root-cause <project> [version]
          cjc-run.py root-cause analyze <step> "<error>"

    用法:
      cjc-run.py root-cause <project> [version]    分析最近构建失败的根因
      cjc-run.py root-cause analyze <step> "<err>"  直接分析错误消息
    """
    if not args:
        print("用法: cjc-run.py root-cause <project> [version]")
        print("      cjc-run.py root-cause analyze <step> \"<error>\"")
        return

    if args[0] == "analyze":
        if len(args) < 3:
            print("用法: cjc-run.py root-cause analyze <step> \"<error>\"")
            return
        step = args[1]
        error_msg = " ".join(args[2:])
        cls = classify_error(error_msg, step)
        print(format_step("根因分析 (直接)"))
        print(f"\n  错误: {error_msg[:120]}...")
        print(f"  步骤: {step}")
        print(f"  根因: {cls['primary']} / {cls['sub_class']} ({cls['confidence']})")
        print(f"\n  💡 建议:")
        for s in cls["suggestions"]:
            print(f"    · {s}")
        return

    project_id = args[0]
    version = args[1] if len(args) > 1 else "latest"
    report = analyze_failure(project_id, version)
    _cmd_root_cause_show(report)
