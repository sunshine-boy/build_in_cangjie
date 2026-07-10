"""
cjc/auto_fix.py — F4 AI 自动补丁生成
========================================
当 engine 未命中知识图谱时, 尝试通过 LLM 生成修复建议。

配置 (P2-5: 已抽到 config.py 统一管理):
  CJC_LLM_API_KEY   — LLM API Key (默认读取 OPENAI_API_KEY)
  CJC_LLM_MODEL     — 模型名 (默认 gpt-4o-mini)
  CJC_LLM_ENDPOINT  — API 端点 (默认 https://api.openai.com/v1/chat/completions)

用法:
  cjc-run.py auto-fix "<error message>"       为错误生成修复建议
  cjc-run.py auto-fix "<error>" --context=<file>  附加上下文文件
"""

import os
import sys
import json
import re
from datetime import datetime, timezone

from .config import LLM_ENABLED, LLM_MODEL
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_text
from .llm_service import call_llm


def generate_fix(error_msg: str, context_text="", kg_matches=None) -> None:
    """生成修复建议

    参数:
        error_msg: 错误消息
        context_text: 额外上下文 (源码/日志)
        kg_matches: 知识图谱匹配结果 (用于提供参考)

    返回:
        dict: {
            "success": True/False,
            "fix": "修复建议文本",
            "source": "llm"/"fallback",
            "model": "gpt-4o-mini",
        }
    """
    # 构建提示词
    from .llm_service import _SYSTEM_PROMPT
    system_prompt = _SYSTEM_PROMPT
    if kg_matches:
        refs = "\n".join(f"- {m.get('id', '?')}: {m.get('title', '')}"
                         for m in kg_matches[:3])
        system_prompt += f"\n\n参考知识条目:\n{refs}"

    user_content = f"## 错误消息\n\n```\n{error_msg[:2000]}\n```\n"
    if context_text:
        user_content += f"\n## 上下文\n\n```\n{context_text[:3000]}\n```\n"
    reply = call_llm(user_content, system_prompt)

    if reply is None:
        # LLM 未配置: 回退到基于规则的简单建议
        return _rule_based_fix(error_msg)
    elif reply.startswith("[API 错误") or reply.startswith("[请求失败") or reply.startswith("[安全拒绝"):
        return {
            "success": False,
            "fix": reply,
            "source": "error",
            "model": LLM_MODEL,
        }
    else:
        return {
            "success": True,
            "fix": reply,
            "source": "llm",
            "model": LLM_MODEL,
        }


def _rule_based_fix(error_msg: str) -> None:
    """基于规则的修复建议 (LLM 不可用时的回退)"""
    error_lower = error_msg.lower()
    suggestions = []

    if "unresolved" in error_lower:
        suggestions = [
            "添加缺失的 use/import 语句",
            "检查引用的符号是否在当前模块或依赖中定义",
            "确认 cjpm.toml 中声明了正确的依赖",
        ]
    elif "type mismatch" in error_lower or "incompatible type" in error_lower:
        suggestions = [
            "检查变量类型与函数参数是否匹配",
            "使用类型转换或显式类型注解",
        ]
    elif "undefined" in error_lower:
        suggestions = [
            "检查标识符是否拼写正确",
            "确认变量/函数在使用前已经声明",
        ]
    elif "not found" in error_lower or "cannot find" in error_lower:
        suggestions = [
            "检查模块名和路径是否拼写正确",
            "确认依赖已正确安装: cjpm update",
        ]
    else:
        suggestions = [
            "运行 cjc-run.py engine '<error>' 查询知识图谱",
            "检查构建日志获取更详细的错误信息",
        ]

    return {
        "success": True,
        "fix": "\n".join(f"• {s}" for s in suggestions),
        "source": "rule_based",
        "model": "none",
    }


def cmd_auto_fix(args: list) -> None:
    """CLI: cjc-run.py auto-fix "<error>" [--context=<file>]

    用法:
      cjc-run.py auto-fix "<error message>"        为错误生成修复建议
      cjc-run.py auto-fix "<error>" --context=<f>   附带源码/日志上下文
      cjc-run.py auto-fix --status                  查看 LLM 配置状态
    """
    if not args:
        print("用法: cjc-run.py auto-fix \"<error message>\" [--context=<file>]")
        print("      cjc-run.py auto-fix --status")
        return

    if args[0] == "--status":
        print(format_step("AI 自动修复配置"))
        print(f"  LLM 端末:   {'✅ 已配置' if LLM_ENABLED else '❌ 未配置'}")
        if LLM_ENABLED:
            print(f"  模型:       {LLM_MODEL}")
            api_key_preview = LLM_API_KEY[:8] + "..." if LLM_API_KEY else ""
            print(f"  API Key:    {api_key_preview}")
        else:
            print(f"  设置环境变量 CJC_LLM_API_KEY 或 OPENAI_API_KEY 启用")
        print(f"  回退策略:   基于规则的本地建议")
        return

    error_msg = args[0]
    context_text = ""
    kg_matches = None

    for a in args[1:]:
        if a.startswith("--context="):
            ctx_path = a.split("=", 1)[1]
            try:
                context_text = load_text(ctx_path)
                print_status(f"已加载上下文: {ctx_path}", "INFO")
            except (OSError, ValueError) as e:
                print_status(f"上下文加载失败: {e}", "WARN")

    print(format_step(f"AI 自动修复 ({'LLM' if LLM_ENABLED else '规则'}模式)"))
    print(f"  错误: {error_msg[:200]}...")

    # 尝试从 engine 获取知识图谱匹配作为参考
    try:
        from .engine_core import match_error_v2
        kg_matches = match_error_v2(error_msg, enable_rag=False)[:3]
        if kg_matches:
            print_status(f"知识图谱匹配 {len(kg_matches)} 条做为参考", "INFO")
    except Exception as e:
        log_json("auto_fix_warn", {"action": "kg_match_reference", "error": str(e)})

    result = generate_fix(error_msg, context_text, kg_matches)
    print()
    if result["success"]:
        print(f"  💡 修复建议 ({result['source']}):")
        print(f"\n{result['fix']}\n")
    else:
        print_status(f"生成失败: {result['fix']}", "WARN")

    log_json("auto_fix", {
        "source": result.get("source"),
        "success": result["success"],
    })
