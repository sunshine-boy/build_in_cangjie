"""
cjc/llm_service.py — 统一 LLM 服务层 (从 auto_fix.py 抽离)
==============================================================
P2-9: 将 _call_llm 从 auto_fix.py 独立到此模块，
供 auto_fix、root_cause 等模块统一调用。

O3 优化: LLM 配置定义在此模块 (LLM 专属), config.py re-export 保持兼容。

环境变量:
  CJC_LLM_API_KEY   — LLM API Key (回退 OPENAI_API_KEY)
  CJC_LLM_MODEL     — 模型名 (默认 gpt-4o-mini)
  CJC_LLM_ENDPOINT  — API 端点 (默认 OpenAI)
  CJC_LLM_INSECURE=1 — 调试用，跳过 HTTPS 检查
"""

import os
import sys
import json
import urllib.request
import urllib.error
from typing import Optional

# 不顶层 import .utils (避免 utils → io_helpers → config → llm_service → utils 循环)
# print_status 仅在错误路径用, 延迟 import

# === LLM 配置 (O3: 从 config.py 迁移至此, LLM 专属模块) ===
# 优先 CJC_LLM_API_KEY, 回退 OPENAI_API_KEY
LLM_API_KEY = os.environ.get("CJC_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
LLM_MODEL = os.environ.get("CJC_LLM_MODEL", "gpt-4o-mini")
LLM_ENDPOINT = os.environ.get(
    "CJC_LLM_ENDPOINT",
    "https://api.openai.com/v1/chat/completions",
)
LLM_ENABLED = bool(LLM_API_KEY)
LLM_TIMEOUT = 60          # 推理超时 (秒)
LLM_MAX_TOKENS = 1024     # 回复最大 token 数

# 安全：非 HTTPS 端点拒绝开关 (调试用，默认关闭)
_LLM_INSECURE = os.environ.get("CJC_LLM_INSECURE", "") == "1"


def _warn_insecure_endpoint():
    """P3-2: inline print_status 替代 `from .utils import print_status`

    旧代码函数体内延迟 import utils 触发 llm_service→utils→io_helpers→config→
    llm_service 延迟环 (arch-lint L0-cycle)。print_status 仅 print 无依赖,
    inline 此处后 llm_service 不再依赖 utils, L0 延迟环消除。
    """
    color = "\033[33m"  # WARN 黄
    reset = "\033[0m"
    print(f"  {color}●{reset} ⚠️ 使用非 HTTPS 端点，API Key 可能被中间人窃取")


def call_llm(prompt: str, system_prompt: Optional[str] = None) -> Optional[str]:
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
            # P3-2: inline print_status 断 L0 延迟环边
            # 旧代码函数体内 `from .utils import print_status` 触发
            # llm_service→utils→io_helpers→config→llm_service 延迟环
            # print_status 仅 print 无依赖, inline 后 llm_service 不再依赖 utils
            _warn_insecure_endpoint()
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
