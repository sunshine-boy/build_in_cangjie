"""cjc/io_helpers.py — IO 读写工具 (O2 拆分自 utils.py)

承载文件读写/序列化/原子追加等 IO 函数, 仅依赖 os/json/yaml + .config (叶模块)。

O2 优化: 从 utils.py (入度 50, 22 函数) 拆出 IO 职责域, 单一职责。
utils.py re-export 保持向后兼容, 下游模块无需修改 import 路径。
"""

import os
import json
import threading
import yaml

from .config import BUILD_CONTEXT_DIR


# 线程安全锁 (atomic_append_jsonl 用)
_jsonl_lock = threading.Lock()


# ─── 文件大小格式化 (N1 下沉: 统一 package_builder/plugin_manager 二副本) ───

def _format_size(size):
    """格式化文件大小 (B/KB/MB/GB/TB 五级)

    N1 下沉: 取自 package_builder 版 (五级), 替代 plugin_manager 的二级简版。
    """
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


# ─── 文本/JSON/YAML 读写 ───────────────────────────────────────

def load_yaml(path: str) -> None:
    """加载 YAML 文件"""
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def save_yaml(path: str, data: dict) -> None:
    """保存 YAML 文件"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        yaml.dump(data, f, allow_unicode=True, default_flow_style=False)


def load_json(path: str) -> None:
    """加载 JSON 文件"""
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path: str, data: dict) -> None:
    """保存 JSON 文件"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def save_text(path: str, content: str) -> None:
    """保存文本文件"""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def load_text(path: str) -> None:
    """加载文本文件"""
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


# ─── 原子追加 (线程安全) ───────────────────────────────────────

def atomic_append_jsonl(path: str, line) -> None:
    """原子追加一行到 JSONL 文件 (线程安全)。

    用 threading.Lock 序列化 + os.write(fd, bytes) 单次系统调用。
    相比 open(path,'a').write(line+'\\n') 的两次用户态 write 调用,
    本实现避免长行交错产生损坏的 JSON 行。

    Args:
        path: JSONL 文件路径
        line: 已序列化的 JSON 字符串 (不含末尾换行)
    """
    data = (line + "\n").encode("utf-8")
    with _jsonl_lock:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, data)
        finally:
            os.close(fd)


# ─── 构建上下文 IO ─────────────────────────────────────────────

def _ctx_file_path(project, version: str) -> None:
    """构建上下文文件路径 (save/load 共用, 保证文件名一致)

    project 可能含 / (如 github/foo), 统一替换为 - 作为文件名片段
    """
    safe_project = project.replace("/", "-")
    return os.path.join(BUILD_CONTEXT_DIR, f".build-context-{safe_project}-{version}")


def load_build_context(project, version: str) -> None:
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


def save_build_context(project, version: str, **kwargs) -> None:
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
