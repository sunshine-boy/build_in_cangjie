"""
cjc/llm_service.py — 统一 LLM 服务层 (从 auto_fix.py 抽离)
==============================================================
P2-9: 将 _call_llm 从 auto_fix.py 独立到此模块，
供 auto_fix、root_cause 等模块统一调用。

配置 (定义在 config.py):
  CJC_LLM_API_KEY   — LLM API Key
  CJC_LLM_MODEL     — 模型名 (默认 gpt-4o-mini)
  CJC_LLM_ENDPOINT  — API 端点
  CJC_LLM_INSECURE=1 — 调试用，跳过 HTTPS 检查
"""

import os
import sys
import json
import urllib.request
import urllib.error

from .config import LLM_API_KEY, LLM_MODEL, LLM_ENDPOINT, LLM_ENABLED, LLM_TIMEOUT, LLM_MAX_TOKENS
from .utils import print_status

# 安全：非 HTTPS 端点拒绝开关 (调试用，默认关闭)
_LLM_INSECURE = os.environ.get("CJC_LLM_INSECURE", "") == "1"


def call_llm(prompt: str, system_prompt: str | None = None) -> str | None:
    """调用 LLM API (OpenAI 兼容格式)

    参数:
        prompt: 用户提示内容
        system_prompt: 可选的系统提示词

    返回:
        str: LLM 回复文本；出错或禁用时返回错误描述字符串或 None
    """
    if not LLM_ENABLED:
        return None

    # 安全: 非 HTTPS 端点拒绝中间人攻击
    if not LLM_ENDPOINT.lower().startswith("https://"):
        if _LLM_INSECURE:
            print_status("⚠️ 使用非 HTTPS 端点，API Key 可能被中间人窃取", "WARN")
        else:
            return "[安全拒绝]: LLM 端点必须使用 HTTPS。设置 CJC_LLM_INSECURE=1 可跳过此检查（不推荐）"

    messages = [{"role": "system", "content": system_prompt or _SYSTEM_PROMPT}]
    messages.append({"role": "user", "content": prompt[:5000]})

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
    except (OSError, ValueError) as e:
        return f"[请求失败]: {str(e)}"


_SYSTEM_PROMPT = """你是一个Cangjie(仓颉)编程语言的编译错误诊断专家。
你的任务是根据编译错误消息和可选的上下文信息，给出修复建议。

请按以下格式输出:
1. **根因分析**: 简要分析错误原因
2. **修复方案**: 具体的代码修改建议
3. **参考**: 如果有相关知识图谱条目, 请引用

注意:
- 只输出修复相关的内容，不要输出额外解释
- 建议要具体、可操作，包含代码示例
- 如果你不确定具体修复，请明确指出
- 不要编造不存在的API或语法"""
