"""
cjc/utils.py - 通用工具函数 (含结构化日志)
"""

import os
import sys
import shlex
import json
import shutil
import yaml
import subprocess
import tarfile
from datetime import datetime, timezone

from .config import BUILD_CONTEXT_DIR


def _safe_extractall(tar, path):
    """安全解压 tar 包, 防路径穿越 (path traversal) 攻击

    P0-1 修复: 旧代码 `tar.extractall(path)` 直接解压, 恶意 tar 包可写入
    `../../etc/passwd` 等任意路径。本函数:
      - 优先使用 Python 3.12+ 的 `filter='data'` (官方推荐, 拒绝绝对路径/
        软链接/.. 等危险成员)
      - 旧版本回退到逐成员校验 (name 不含 .. / 非绝对路径 / 非软链接指向外部)

    Args:
        tar: 已打开的 tarfile.TarFile 对象
        path: 解压目标目录
    """
    # 优先用 3.12+ 的 data filter
    try:
        tar.extractall(path, filter="data")
        return
    except TypeError:
        # 旧 Python 无 filter 参数, 走手动校验
        pass

    base = os.path.realpath(path)
    for member in tar.getmembers():
        # 拒绝绝对路径
        if os.path.isabs(member.name) or member.name.startswith("/"):
            raise ValueError(f"拒绝绝对路径成员: {member.name}")
        # 拒绝 .. 穿越
        if ".." in member.name.split("/"):
            raise ValueError(f"拒绝路径穿越成员: {member.name}")
        # 校验最终落点在 base 内
        target = os.path.realpath(os.path.join(path, member.name))
        if not (target == base or target.startswith(base + os.sep)):
            raise ValueError(f"成员逃逸目标目录: {member.name}")
        # 软链接需校验 linkname 不指向外部
        if member.issym() or member.islnk():
            link_target = os.path.realpath(os.path.join(path, member.linkname))
            if not (link_target == base or link_target.startswith(base + os.sep)):
                raise ValueError(f"软链接指向外部: {member.name} -> {member.linkname}")

    tar.extractall(path)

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


def load_yaml(path):
    """加载 YAML 文件"""
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def save_yaml(path, data):
    """保存 YAML 文件"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        yaml.dump(data, f, allow_unicode=True, default_flow_style=False)


def load_json(path):
    """加载 JSON 文件"""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path, data):
    """保存 JSON 文件"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def save_text(path, content):
    """保存文本文件"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def load_text(path):
    """加载文本文件"""
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def run_cmd(cmd, cwd=None, timeout=None, capture=True):
    """执行命令并返回结果 (无 shell=True, 使用 shlex.split 防注入)"""
    try:
        result = subprocess.run(
            shlex.split(cmd) if isinstance(cmd, str) else cmd,
            cwd=cwd,
            capture_output=capture,
            text=True,
            timeout=timeout,
        )
        return {
            "success": result.returncode == 0,
            "returncode": result.returncode,
            "stdout": result.stdout.strip() if capture else "",
            "stderr": result.stderr.strip() if capture else "",
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": f"命令超时: {cmd}",
        }
    except Exception as e:
        return {
            "success": False,
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
        }


def check_tool(tool_name):
    """检查工具是否可用 (零依赖跨平台, 不走 shell 拼接)

    用 shutil.which 替代旧的 `which X || where X` 字符串拼接:
      - 跨平台 (Windows/macOS/Linux 统一行为)
      - 不启动子 shell, 避免命令注入面
      - 返回 path 字符串或 None
    """
    return shutil.which(tool_name) is not None


def timestamp():
    """获取当前时间戳"""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def format_step(step_name):
    """格式化步骤输出"""
    return f"\n{'─' * 60}\n  [{step_name}]\n{'─' * 60}"


def print_status(msg, level="INFO"):
    """格式化状态输出（同时可选输出 JSON Lines）"""
    prefix = {"INFO": "  ℹ ", "OK": "  ✅", "WARN": "  ⚠ ", "ERROR": "  ❌", "STEP": "  ▶ "}
    p = prefix.get(level, "  · ")
    print(f"{p} {msg}")
    if _JSON_LOG_ENABLED:
        log_json("status", {"message": msg, "level": level})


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
        with open(_JSON_LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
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


def _ctx_file_path(project, version):
    """构建上下文文件路径 (save/load 共用, 保证文件名一致)

    project 可能含 / (如 github/foo), 统一替换为 - 作为文件名片段
    """
    safe_project = project.replace("/", "-")
    return os.path.join(BUILD_CONTEXT_DIR, f".build-context-{safe_project}-{version}")


def load_build_context(project, version):
    """加载构建上下文

    优先按 JSON 格式解析 (新格式); 失败则回退旧 key=value 文本格式 (向后兼容)。
    文件统一 UTF-8 编码。
    """
    ctx_file = _ctx_file_path(project, version)
    if not os.path.exists(ctx_file):
        return {}

    try:
        with open(ctx_file, "r", encoding="utf-8") as f:
            content = f.read()
    except OSError:
        return {}

    # 优先尝试 JSON 解析 (新格式)
    try:
        ctx = json.loads(content)
        if isinstance(ctx, dict):
            return ctx
    except (json.JSONDecodeError, ValueError):
        pass

    # 回退: 旧 key=value 文本格式 (向后兼容已存在的 ctx 文件)
    ctx = {}
    for line in content.splitlines():
        if "=" in line:
            k, v = line.strip().split("=", 1)
            ctx[k.strip()] = v.strip()
    return ctx


def save_build_context(project, version, **kwargs):
    """保存构建上下文 (JSON 格式, UTF-8 编码)

    迁移自旧 key=value 文本格式, 统一与 save_json/load_json 一致。
    旧 ctx 文件仍可被 load_build_context 回退读取。
    """
    ctx_file = _ctx_file_path(project, version)
    os.makedirs(os.path.dirname(ctx_file), exist_ok=True)

    ctx = {"PROJECT": project, "VERSION": version}
    ctx.update(kwargs)

    with open(ctx_file, "w", encoding="utf-8") as f:
        json.dump(ctx, f, ensure_ascii=False, indent=2)
