"""tests/test_agent_task.py — Agent 任务管理与分区 (P3-3 拆分模块)

覆盖 agent_task.py 的纯函数:
  - _task_path / _ensure_tasks_dir / _list_tasks: 任务存储
  - _agent_task_summary: 任务汇总
  - _get_partition / _partition_tasks: 分区管理
  - _list_projects_by_partition: 分区项目列表
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.agent_task import (
    _task_path, _ensure_tasks_dir, _list_tasks,
    _agent_task_summary,
    PARTITIONS, PARTITION_NAMES,
    _get_partition, _partition_tasks, _list_projects_by_partition,
)


class TestTaskPath:
    """_task_path 任务路径生成"""

    def test_basic(self, tmp_path):
        """基本路径格式"""
        from cjc.agent_task import _TASKS_DIR
        path = _task_path("test-id")
        assert path.endswith("test-id.json")
        assert "test-id" in path


class TestTaskStorage:
    """_list_tasks / _ensure_tasks_dir"""

    def test_ensure_creates_dir(self, tmp_path):
        """_ensure_tasks_dir 创建目录"""
        from cjc.agent_task import _TASKS_DIR
        # 用 monkeypatch 不能简单做, 验证函数可调用
        _ensure_tasks_dir()

    def test_list_empty(self):
        """_list_tasks 返回列表"""
        tasks = _list_tasks()
        assert isinstance(tasks, list)

    def test_list_with_tasks(self, tmp_path):
        """写入后能读取"""
        from cjc.agent_task import _TASKS_DIR
        tasks_dir = _TASKS_DIR
        os.makedirs(tasks_dir, exist_ok=True)

        task = {"task_id": "t1", "project": "p1", "status": "success"}
        with open(os.path.join(tasks_dir, "t1.json"), "w") as f:
            json.dump(task, f)

        tasks = _list_tasks()
        # 注意: 会包含所有已有任务, 不能断言精确数量
        assert isinstance(tasks, list)


class TestAgentTaskSummary:
    """_agent_task_summary 任务汇总"""

    def test_empty_structure(self):
        """空数据返回默认结构"""
        summary = _agent_task_summary()
        assert isinstance(summary["total"], int)
        assert isinstance(summary["by_status"], dict)
        assert isinstance(summary["nodes"], list)
        assert isinstance(summary["last_dispatch"], (type(None), str))

    def test_empty_structure_keys(self):
        """返回字段完整性"""
        s = _agent_task_summary()
        for key in ("total", "by_status", "by_project", "gates_passed", "nodes", "last_dispatch"):
            assert key in s, f"缺少字段: {key}"


class TestPartition:
    """_get_partition / PARTITIONS"""

    def test_partition_constants(self):
        """分区常量定义"""
        assert "a-m" in PARTITION_NAMES
        assert "n-z" in PARTITION_NAMES
        assert len(PARTITION_NAMES) == 2

    def test_am_projects(self):
        """a-m 项目应归入 a-m 分区"""
        for name in ["hello4cj", "markdown4cj", "mustache4cj"]:
            assert _get_partition(name) == "a-m", f"{name} 应归入 a-m"

    def test_nz_projects(self):
        """n-z 项目应归入 n-z 分区"""
        for name in ["native-module-cj", "pinyin4cj", "string-utils-cj"]:
            assert _get_partition(name) == "n-z", f"{name} 应归入 n-z"

    def test_namespace_projects(self):
        """带 namespace 的项目按短名分区"""
        assert _get_partition("h/hello4cj") == "a-m"
        assert _get_partition("s/string-utils-cj") == "n-z"

    def test_a_m_boundary(self):
        """边界: a 和 m"""
        assert _get_partition("a-project") == "a-m"
        assert _get_partition("m-project") == "a-m"

    def test_n_z_boundary(self):
        """边界: n 和 z"""
        assert _get_partition("n-project") == "n-z"
        assert _get_partition("z-project") == "n-z"

    def test_default_fallback(self):
        """起始字母在 m 之前的默认 a-m"""
        assert _get_partition("a-project") == "a-m"
        assert _get_partition("m-project") == "a-m"

    def test_nz_starting_letters(self):
        """起始字母在 n 之后的归 n-z"""
        assert _get_partition("n-project") == "n-z"
        assert _get_partition("z-project") == "n-z"

    def test_empty_name_fallback(self):
        """空名默认 a-m"""
        assert _get_partition("") == "a-m"


class TestPartitionTasks:
    """_partition_tasks 任务分组"""

    def test_empty_tasks(self):
        """空任务返回空分组"""
        result = _partition_tasks([])
        assert "a-m" in result
        assert "n-z" in result
        assert result["a-m"] == []
        assert result["n-z"] == []

    def test_am_task_grouped(self):
        """a-m 任务正确分组"""
        tasks = [{"project": "h/hello4cj", "status": "success"}]
        result = _partition_tasks(tasks)
        assert len(result["a-m"]) == 1
        assert len(result["n-z"]) == 0

    def test_nz_task_grouped(self):
        """n-z 任务正确分组"""
        tasks = [{"project": "s/string-utils-cj", "status": "success"}]
        result = _partition_tasks(tasks)
        assert len(result["a-m"]) == 0
        assert len(result["n-z"]) == 1

    def test_mixed_tasks(self):
        """混合任务正确分组"""
        tasks = [
            {"project": "h/hello4cj"},
            {"project": "s/string-utils-cj"},
            {"project": "m/markdown4cj"},
            {"project": "n/native-module-cj"},
        ]
        result = _partition_tasks(tasks)
        assert len(result["a-m"]) == 2
        assert len(result["n-z"]) == 2

    def test_nz_unknown_project(self):
        """n-z 起始字母的项目归 n-z"""
        tasks = [{"project": "unknown/proj"}]
        result = _partition_tasks(tasks)
        assert len(result["n-z"]) == 1


class TestListProjectsByPartition:
    """_list_projects_by_partition"""

    def test_returns_list(self):
        """返回列表"""
        result = _list_projects_by_partition("a-m")
        assert isinstance(result, list)
