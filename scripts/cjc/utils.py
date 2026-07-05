"""
cjc/utils.py - 通用工具函数 (含结构化日志)

O2 拆分: IO/HTTP/命令/安全职责已拆到独立模块, 本模块保留日志/输出核心,
并 re-export 过渡期兼容 (下游模块无需修改 import 路径)。

拆分去向:
  - io_helpers.py: load_text/save_text/load_yaml/save_yaml/load_json/save_json/
                   atomic_append_jsonl/load_build_context/save_build_context/_ctx_file_path
  - http.py:       http_get/http_put/http_head
  - cmd.py:        run_cmd/check_tool
  - security.py:   _safe_extractall
"""

import os
import json
from datetime import datetime, timezone

# O2 re-export: 保持向后兼容 (下游 import from .utils 仍可用)
from .io_helpers import (
    load_yaml, save_yaml, load_json, save_json, load_text, save_text,
    atomic_append_jsonl, _ctx_file_path, load_build_context, save_build_context,
)
from .http import http_get, http_put, http_head
from .cmd import run_cmd, check_tool
from .security import _safe_extractall


# === 结构化日志配置 ===
_JSON_LOG_ENABLED = os.environ.get("CJC_JSON_LOG", "0") == "1"
_JSON_LOG_FILE = os.environ.get("CJC_JSON_LOG_FILE", None)


def enable_json_logging(filepath=None):
    """启用 JSON Lines 结构化日志

    用法:
      enable_json_logging("build_output.jsonl")
    """
    global _JSON_LOG_ENABLED, _JSON_LOG_FILE
    _JSON_LOG_ENABLED = True
    if filepath:
        _JSON_LOG_FILE = filepath
        os.makedirs(os.path.dirname(filepath) or ".", exist_ok=True)


def timestamp():
    """ISO8601 时间戳 (秒级)"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def format_step(step_name):
    """格式化步骤名输出"""
    return f"\n{'─' * 60}\n  {step_name}\n{'─' * 60}"


def print_status(msg, level="INFO"):
    """彩色状态输出"""
    color = {"OK": "\033[32m", "WARN": "\033[33m", "ERROR": "\033[31m"}.get(level, "\033[36m")
    reset = "\033[0m"
    print(f"  {color}●{reset} {msg}")


def log_json(event, data=None):
    """输出 JSON Lines 结构化日志 (用于仪表盘/监控消费)

    事件类型:
      status     — 状态输出
      step_start — 步骤开始
      step_end   — 步骤结束
      error      — 错误/异常
      metric     — 性能指标
    """
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
    }
    if data:
        entry.update(data)
    line = json.dumps(entry, ensure_ascii=False)
    if _JSON_LOG_FILE:
        atomic_append_jsonl(_JSON_LOG_FILE, line)
    else:
        print(f"  [json] {line}")


def print_handoff(project, version, step, error, deps=None):
    """输出 HANDOFF 结构化中断块"""
    print(f"\n{'=' * 60}")
    print(f"  HANDOFF — 构建中断")
    print(f"{'=' * 60}")
    print(f"  PROJECT:        {project}")
    print(f"  VERSION:        {version}")
    print(f"  CURRENT_STEP:   {step}")
    print(f"  EXIT_REASON:    {error}")
    if deps:
        print(f"  MISSING_DEPS:   {', '.join(deps)}")
    print(f"  RESUME_CMD:     cjc-run.py build {project} --resume-from=Step{step}")
    print(f"  TIMESTAMP:      {timestamp()}")
    print(f"{'=' * 60}\n")
