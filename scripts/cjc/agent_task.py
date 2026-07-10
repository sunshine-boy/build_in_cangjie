"""
cjc/agent_task.py — Agent 任务存储与分区管理
==============================================
从 agent_runner.py 拆分 (P3-3), 职责:
  - 子Agent 任务存储/读取/汇总 (_TASKS_DIR)
  - B4 多主Agent 分区管理 (a-m / n-z)

依赖: config (ARCHIVES_DIR) + utils
"""

import os
import json
from datetime import datetime
from collections import OrderedDict, Counter

from .config import ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import save_text, load_text


# ─── 子Agent 任务状态存储 ─────────────────────────────────────

_TASKS_DIR = os.path.join(ARCHIVES_DIR, "_agent_tasks")


def _task_path(task_id):
    return os.path.join(_TASKS_DIR, f"{task_id}.json")


def _ensure_tasks_dir():
    os.makedirs(_TASKS_DIR, exist_ok=True)


def _list_tasks():
    """列出所有子Agent任务"""
    if not os.path.isdir(_TASKS_DIR):
        return []
    tasks = []
    for fn in sorted(os.listdir(_TASKS_DIR)):
        if fn.endswith(".json"):
            try:
                data = json.loads(load_text(os.path.join(_TASKS_DIR, fn)))
                tasks.append(data)
            except (json.JSONDecodeError, OSError) as e:
                log_json("agent_task_warn", {"action": "list", "file": fn, "error": str(e)})
                continue
    return tasks


def _agent_task_summary():
    """收集所有子Agent任务的汇总信息, 供 dashboard/CLI 使用

    返回:
        dict: {
            "total": int,
            "by_status": {"success": N, "failed": N, ...},
            "by_project": {project_id: status},
            "gates_passed": {gate: pass_count},
            "nodes": [{"id", "project", "status", "gates", ...}, ...],
            "last_dispatch": timestamp or None,
        }
    """
    tasks = _list_tasks()
    if not tasks:
        return {
            "total": 0, "by_status": {}, "by_project": {},
            "gates_passed": {}, "nodes": [], "last_dispatch": None,
        }

    by_status = Counter()
    by_project = {}
    gates_passed = Counter()
    gates_total = Counter()
    nodes = []
    latest_ts = ""

    for t in tasks:
        status = t.get("status", "unknown")
        by_status[status] += 1
        proj = t.get("project", "?")
        ver = t.get("version", "?")
        ts = t.get("timestamp", "")
        by_project[f"{proj} v{ver}"] = status
        if ts > latest_ts:
            latest_ts = ts
        gates = t.get("quality", {}).get("gates", {})
        for gk, gv in gates.items():
            gates_total[gk] += 1
            if gv == "pass":
                gates_passed[gk] += 1
        nodes.append({
            "id": t.get("task_id", "")[:16],
            "project": proj, "version": ver,
            "status": status,
            "build_ok": t.get("build", {}).get("success", False),
            "gates": gates,
            "rework_needed": t.get("rework", {}).get("needed", False),
            "timestamp": ts,
        })

    return {
        "total": len(tasks),
        "by_status": dict(by_status),
        "by_project": by_project,
        "gates_passed": dict(gates_passed),
        "gates_total": dict(gates_total),
        "nodes": nodes,
        "last_dispatch": latest_ts or None,
    }


# ─── B4 多主Agent 分区管理 ─────────────────────────────────────

# 分区定义: 按项目首字母分组
PARTITIONS = {
    "a-m": (lambda p: p[:1].lower() <= 'm'),
    "n-z": (lambda p: p[:1].lower() > 'm'),
}
PARTITION_NAMES = ["a-m", "n-z"]


def _get_partition(project_id: str) -> None:
    """返回项目所属的分区名 (a-m / n-z)"""
    name = project_id.split("/")[-1]
    for pname, predicate in PARTITIONS.items():
        if predicate(name):
            return pname
    return "a-m"  # 默认


def _partition_tasks(tasks):
    """将任务按分区分组"""
    result = {p: [] for p in PARTITION_NAMES}
    for t in tasks:
        pname = _get_partition(t.get("project", ""))
        result.setdefault(pname, []).append(t)
    return result


def _list_projects_by_partition(partition=None):
    """列出给定分区的所有注册项目"""
    if not os.path.isdir(ARCHIVES_DIR):
        return []
    projects = []
    for ns in sorted(os.listdir(ARCHIVES_DIR)):
        ns_path = os.path.join(ARCHIVES_DIR, ns)
        if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
            continue
        for proj in sorted(os.listdir(ns_path)):
            if os.path.isdir(os.path.join(ns_path, proj)):
                if partition is None or _get_partition(proj) == partition:
                    projects.append(f"{ns}/{proj}")
    return projects
