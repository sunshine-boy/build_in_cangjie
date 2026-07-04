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

from .config import LLM_API_KEY, LLM_MODEL, LLM_ENDPOINT, LLM_ENABLED, LLM_TIMEOUT, LLM_MAX_TOKENS
from .utils import print_status, format_step, timestamp, log_json, load_text

# 安全：非 HTTPS 端点拒绝开关 (调试用，默认关闭)
# 设置 CJC_LLM_INSECURE=1 可跳过 HTTPS 检查
_LLM_INSECURE = os.environ.get("CJC_LLM_INSECURE", "") == "1"


# 系统提示词模板
_SYSTEM_PROMPT = """你是一个Cangjie(仓颉)编程语言的编译错误诊断专家。
你的任务是根据编译错误消息和可选的上下文信息，给出修复建议。

请按以下格式输出:
1. **根因分析**: 简要分析错误原因
2. **修复方案**: 具体的代码修改建议
3. **参考**: 如果有相关知识图谱条目, 请引用

注意:
- 只回答与Cangjie编译相关的问题
- 如果错误信息不明确, 请说明需要更多上下文
- 不要编造不存在的API或语法"""


def _call_llm(error_msg, context_text="", system_prompt=None):
    """调用 LLM API (OpenAI 兼容格式)

    参数:
        error_msg: 错误消息
        context_text: 可选的上下文文本 (如源码片段、日志)
        system_prompt: 可选的系统提示词

    返回:
        str: LLM 回复, 或错误信息
    """
    if not LLM_ENABLED:
        return None

    # 安全: 非 HTTPS 端点拒绝中间人攻击
    if not LLM_ENDPOINT.lower().startswith("https://"):
        if _LLM_INSECURE:
            print_status("⚠️ 使用非 HTTPS 端点，API Key 可能被中间人窃取", "WARN")
        else:
            return "[安全拒绝]: LLM 端点必须使用 HTTPS。设置 CJC_LLM_INSECURE=1 可跳过此检查（不推荐）"

    import urllib.request
    import urllib.error

    messages = [{"role": "system", "content": system_prompt or _SYSTEM_PROMPT}]

    user_content = f"## 错误消息\n\n```\n{error_msg[:2000]}\n```\n"
    if context_text:
        user_content += f"\n## 上下文\n\n```\n{context_text[:3000]}\n```\n"
    messages.append({"role": "user", "content": user_content})

    payload = json.dumps({
        "model": LLM_MODEL,
        "messages": messages,
        "temperature": 0.3,
        "max_tokens": LLM_MAX_TOKENS,
    }).encode("utf-8")

    try:
        req = urllib.request.Request(
            LLM_ENDPOINT,
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {LLM_API_KEY}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=LLM_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            reply = data["choices"][0]["message"]["content"]
            return reply.strip()
    except urllib.error.HTTPError as e:
        error_body = e.read().decode("utf-8", errors="replace")[:500]
        return f"[API 错误 {e.code}]: {error_body}"
    except Exception as e:
        return f"[请求失败]: {str(e)}"


def generate_fix(error_msg, context_text="", kg_matches=None):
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
    system_prompt = _SYSTEM_PROMPT
    if kg_matches:
        refs = "\n".join(f"- {m.get('id', '?')}: {m.get('title', '')}"
                         for m in kg_matches[:3])
        system_prompt += f"\n\n参考知识条目:\n{refs}"

    reply = _call_llm(error_msg, context_text, system_prompt)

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


def _rule_based_fix(error_msg):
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


def cmd_auto_fix(args):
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
            except Exception as e:
                print_status(f"上下文加载失败: {e}", "WARN")

    print(format_step(f"AI 自动修复 ({'LLM' if LLM_ENABLED else '规则'}模式)"))
    print(f"  错误: {error_msg[:200]}...")

    # 尝试从 engine 获取知识图谱匹配作为参考
    try:
        from .engine_v2 import match_error_v2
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
