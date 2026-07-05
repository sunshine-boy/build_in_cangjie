"""
cjc/agent_memory.py — B3 Agent 记忆持久化
=============================================
子Agent 构建经验 → 持久化存储 → 同类项目复用。

数据流:
  1. 子Agent 构建成功 → 记录经验 (项目名/版本/关键步骤/错误模式/解决方案)
  2. 记忆按项目类型索引 (如 markdown, mustache, ffi)
  3. 下次 spawn 同类项目 → 优先注入历史经验到上下文

存储:
  .build-contexts/.agent-memory/
    memory_index.json      — 按项目类型索引
    memories.jsonl         — 所有记忆条目
"""

import os
import json
import sys
import re
from datetime import datetime, timezone
from collections import defaultdict

from .config import BUILD_CONTEXT_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_json, save_json, atomic_append_jsonl


# ================================================================
#  存储
# ================================================================

_MEMORY_DIR = os.path.join(BUILD_CONTEXT_DIR, ".agent-memory")
_MEMORY_FILE = os.path.join(_MEMORY_DIR, "memories.jsonl")
_INDEX_FILE = os.path.join(_MEMORY_DIR, "memory_index.json")

# 项目类型匹配规则 (项目名 → 类型标签)
_PROJECT_TYPE_PATTERNS = [
    ("markdown",   ["markdown", "parser", "md", "document"]),
    ("mustache",   ["template", "mustache", "render"]),
    ("pinyin",     ["pinyin", "chinese", "string", "encoding"]),
    ("string",     ["string", "text", "encoding"]),
    ("native",     ["ffi", "native", "cffi", "binding"]),
    ("hello",      ["hello", "example", "basic"]),
    ("json",       ["json", "serialize", "serialization"]),
    ("network",    ["network", "http", "tcp", "websocket"]),
]


def _ensure_dir():
    os.makedirs(_MEMORY_DIR, exist_ok=True)


def _detect_project_types(project_id):
    """从项目名推断项目类型标签"""
    name = project_id.lower().split("/")[-1].replace("4cj", "")
    types = []
    for pattern, tags in _PROJECT_TYPE_PATTERNS:
        if pattern in name:
            types.extend(tags)
    if not types:
        types.append("general")
    return list(set(types))


# ================================================================
#  1. 记录经验 (构建成功后调用)
# ================================================================

def record_experience(project_id, version, build_success=True, error_patterns=None,
                      solutions=None, step_durations=None, gate_results=None):
    """记录子Agent的构建经验
    
    在 execute_and_report 成功后调用。
    
    参数:
        project_id: 项目 ID
        version: 版本号
        build_success: 构建是否成功
        error_patterns: 遇到的错误模式列表
        solutions: 应用的解决方案列表
        step_durations: 步骤耗时字典
        gate_results: 质量门禁结果
    """
    _ensure_dir()

    # 推断项目类型
    project_types = _detect_project_types(project_id)

    # 从 project_id 提取项目名 (去掉 namespace)
    name = project_id.split("/")[-1]
    namespace = project_id.split("/")[0] if "/" in project_id else ""

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "project_id": project_id,
        "project_name": name,
        "namespace": namespace,
        "version": version,
        "project_types": project_types,
        "build_success": build_success,
        "error_patterns": error_patterns or [],
        "solutions": solutions or [],
        "step_durations": step_durations or {},
        "gate_results": gate_results or {},
        # 关键词: 用于检索匹配
        "keywords": project_types + [name, namespace] if namespace else project_types + [name],
    }

    # 追加到 memories.jsonl
    atomic_append_jsonl(_MEMORY_FILE, json.dumps(entry, ensure_ascii=False))

    # 更新索引
    _update_index(entry)

    print_status(f"Agent 记忆: 已记录 {project_id} v{version} 的构建经验", "INFO")
    log_json("agent_memory", {
        "action": "record",
        "project_id": project_id,
        "version": version,
        "types": project_types,
        "success": build_success,
    })

    return entry


def _update_index(entry):
    """更新按项目类型索引"""
    index = _load_index()

    for ptype in entry.get("project_types", []):
        if ptype not in index:
            index[ptype] = {"entries": [], "count": 0}
        # 只存储摘要信息到索引
        index[ptype]["entries"].append({
            "project_id": entry["project_id"],
            "project_name": entry["project_name"],
            "version": entry["version"],
            "timestamp": entry["timestamp"],
            "build_success": entry["build_success"],
            "error_count": len(entry.get("error_patterns", [])),
        })
        index[ptype]["count"] = len(index[ptype]["entries"])

    save_json(_INDEX_FILE, index)


def _load_index():
    """加载记忆索引"""
    if not os.path.exists(_INDEX_FILE):
        return {}
    try:
        return load_json(_INDEX_FILE)
    except (OSError, ValueError) as e:  # JSON 损坏/文件不可读 → 降级空索引
        log_json("agent_memory_warn", {"action": "load_index", "error": str(e)})
        return {}


# ================================================================
#  2. 检索记忆 (spawn 时调用)
# ================================================================

def recall_memories(project_id, top_k=5, max_age_days=30):
    """检索与目标项目相关的历史经验记忆
    
    在 generate_subagent_context 中调用，注入到子Agent上下文。
    
    参数:
        project_id: 目标项目 ID
        top_k: 返回最多 K 条记忆
        max_age_days: 只考虑最近 N 天的记忆
    
    返回:
        list[dict]: 相关记忆条目列表 (按相关性降序)
    """
    # 1. 推断目标项目类型
    target_types = _detect_project_types(project_id)
    target_name = project_id.split("/")[-1].lower()

    # 2. 加载所有记忆
    memories = _load_memories()
    if not memories:
        return []

    # 3. 评分: 按项目类型匹配 + 项目名关键词
    scored = []
    for m in memories:
        score = 0.0
        m_types = m.get("project_types", [])
        m_keywords = m.get("keywords", [])

        # 3a. 类型匹配加分
        for tt in target_types:
            if tt in m_types:
                score += 1.0

        # 3b. 同名项目优先 (精确匹配)
        if m.get("project_name", "").lower() == target_name:
            score += 2.0

        # 3c. 关键词匹配
        target_parts = set(target_name.replace("-", "_").split("_"))
        for kw in m_keywords:
            if kw.lower() in target_name:
                score += 0.5
            # 反向匹配
            for tp in target_parts:
                if len(tp) > 2 and tp in kw.lower():
                    score += 0.3

        # 3d. 排除自身 (同一个 project_id + version)
        if m.get("project_id") == project_id:
            score -= 3.0

        if score > 0:
            scored.append((score, m))

    # 4. 排序取 top-K
    scored.sort(key=lambda x: -x[0])
    top = [m for _, m in scored[:top_k]]

    return top


def _load_memories(limit=200):
    """加载记忆 (最近 N 条)"""
    if not os.path.exists(_MEMORY_FILE):
        return []

    records = []
    with open(_MEMORY_FILE, "r", encoding="utf-8") as f:
        for line in f:
            try:
                records.append(json.loads(line.strip()))
            except json.JSONDecodeError:
                continue

    return records[-limit:]


# ================================================================
#  3. 注入到子Agent上下文
# ================================================================

def inject_memory_to_context(context, project_id, top_k=5):
    """将相关历史经验注入到子Agent上下文
    
    在 generate_subagent_context 中调用, 将 recall_memories 的结果
    作为 "memory" 字段注入到 context 中。
    
    参数:
        context: 子Agent上下文 dict (由 generate_subagent_context 生成)
        project_id: 目标项目 ID
        top_k: 注入最多 K 条记忆
    
    返回:
        dict: 增强后的 context
    """
    memories = recall_memories(project_id, top_k=top_k)

    if not memories:
        context["memory"] = {
            "available": False,
            "count": 0,
            "note": "无历史经验，首次构建",
        }
        return context

    # 构建注入的记忆 (精简版, 避免上下文过大)
    memory_summary = []
    for m in memories:
        entry = {
            "project": f"{m.get('project_name', '?')} v{m.get('version', '?')}",
            "success": m.get("build_success", False),
            "types": m.get("project_types", []),
            "errors": m.get("error_patterns", [])[:3],       # 最多3个错误
            "solutions": m.get("solutions", [])[:2],          # 最多2个方案
            "timestamp": m.get("timestamp", "")[:10],
        }
        memory_summary.append(entry)

    context["memory"] = {
        "available": True,
        "count": len(memories),
        "experiences": memory_summary,
        "note": "以下为相似项目的历史经验，供参考。部分错误模式可能具有通用性。",
    }

    return context


# ================================================================
#  4. 清理与统计
# ================================================================

def memory_stats():
    """记忆统计"""
    memories = _load_memories(limit=9999)
    if not memories:
        return {"total": 0, "by_type": {}, "success_rate": 0, "projects": []}

    total = len(memories)
    success = sum(1 for m in memories if m.get("build_success"))
    by_type = defaultdict(int)
    projects = []

    for m in memories:
        for t in m.get("project_types", []):
            by_type[t] += 1
        pid = m.get("project_id", "")
        if pid and pid not in projects:
            projects.append(pid)

    return {
        "total": total,
        "success_rate": round(success / max(total, 1), 3),
        "by_type": dict(by_type),
        "unique_projects": len(projects),
        "projects": projects,
    }


# ================================================================
#  CLI 入口
# ================================================================

def cmd_agent_memory(args):
    """CLI: cjc-run.py agent memory [stats|recall|list]
    
    用法:
      cjc-run.py agent memory stats     记忆统计
      cjc-run.py agent memory recall <project>  测试回忆 (模拟)
      cjc-run.py agent memory list      列出所有记忆
    """
    subcmd = args[0] if args else "stats"

    if subcmd == "stats":
        _cmd_memory_stats()
    elif subcmd == "recall":
        project_id = args[1] if len(args) > 1 else ""
        if not project_id:
            print("用法: cjc-run.py agent memory recall <project_id>")
            return
        _cmd_memory_recall(project_id)
    elif subcmd == "list":
        _cmd_memory_list()
    else:
        print(f"未知子命令: {subcmd}")
        print("  用法: cjc-run.py agent memory [stats|recall|list]")


def _cmd_memory_stats():
    """显示记忆统计"""
    stats = memory_stats()
    print(format_step("🧠 Agent 记忆统计"))
    if stats["total"] == 0:
        print_status("无记忆数据。构建成功后子Agent经验将自动记录。", "INFO")
        return

    print(f"  总记忆条目: {stats['total']}")
    print(f"  成功率:     {stats['success_rate']*100:.0f}%")
    print(f"  独立项目:   {stats['unique_projects']}")
    print()

    if stats.get("by_type"):
        print(f"  按类型分布:")
        for ptype, count in sorted(stats["by_type"].items(), key=lambda x: -x[1]):
            bar = "█" * min(count, 20)
            print(f"    {ptype:<12} {bar} {count}")


def _cmd_memory_recall(project_id):
    """测试回忆: 显示与目标项目相关的历史经验"""
    print(format_step(f"记忆回顾: {project_id}"))

    types = _detect_project_types(project_id)
    print(f"  项目类型: {', '.join(types) if types else 'general'}")

    memories = recall_memories(project_id, top_k=5)
    if not memories:
        print_status("未找到相关历史记忆", "INFO")
        return

    print(f"\n  找到 {len(memories)} 条相关记忆:\n")
    for i, m in enumerate(memories, 1):
        proj = f"{m.get('project_name', '?')} v{m.get('version', '?')}"
        status = "✅" if m.get("build_success") else "❌"
        types_str = ", ".join(m.get("project_types", []))
        errors = m.get("error_patterns", [])
        err_str = "; ".join(errors[:3]) if errors else "(无)"
        print(f"  [{i}] {status} {proj}")
        print(f"      类型: {types_str}")
        print(f"      时间: {m.get('timestamp', '?')[:16]}")
        if errors:
            print(f"      错误: {err_str[:120]}")


def _cmd_memory_list():
    """列出所有记忆"""
    memories = _load_memories(limit=50)
    if not memories:
        print_status("无记忆数据", "INFO")
        return

    print(format_step(f"记忆列表 ({len(memories)} 条)"))
    for m in memories:
        proj = f"{m.get('project_name', '?')} v{m.get('version', '?')}"
        status = "✅" if m.get("build_success") else "❌"
        ts = m.get("timestamp", "?")[:16]
        types = ", ".join(m.get("project_types", []))
        print(f"  {status} {proj:<30} [{types:<12}] {ts}")
