"""tests/test_dashboard.py — 仪表盘模块 (路线图 G0)

覆盖 dashboard.py 的纯函数:
  - _count_projects / _count_knowledge: 项目/条目统计
  - _load_metrics: 构建指标加载
  - _load_build_heatmap_data: 热力图数据
  - _load_error_distribution: 错误分布
  - _load_kg_growth_data: KG 增长曲线
  - _build_heatmap_html / _build_error_pie_html / _build_kg_growth_html: HTML 生成
  - _build_agent_topology_html: Agent 拓扑 HTML
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.dashboard import (
    _count_projects,
    _count_knowledge,
    _load_metrics,
    _load_build_heatmap_data,
    _load_error_distribution,
    _load_kg_growth_data,
    _build_heatmap_html,
    _build_error_pie_html,
    _build_kg_growth_html,
    _build_agent_topology_html,
    generate_dashboard,
    cmd_dashboard,
)


class TestCountProjects:
    """_count_projects 项目统计"""

    def test_returns_int(self):
        count = _count_projects()
        assert isinstance(count, int)


class TestCountKnowledge:
    """_count_knowledge 知识图谱统计"""

    def test_returns_tuple(self):
        kv, md = _count_knowledge()
        assert isinstance(kv, int)
        assert isinstance(md, int)

    def test_kv_md_positive(self):
        kv, md = _count_knowledge()
        assert kv >= 0
        assert md >= 0


class TestLoadMetrics:
    """_load_metrics 构建指标"""

    def test_returns_tuple(self):
        count, last = _load_metrics()
        assert isinstance(count, int)
        assert isinstance(last, str)


class TestLoadBuildHeatmapData:
    """_load_build_heatmap_data 热力图数据"""

    def test_returns_list(self):
        data = _load_build_heatmap_data(days=7)
        assert isinstance(data, list)

    def test_days_count(self):
        data = _load_build_heatmap_data(days=5)
        assert len(data) <= 5

    def test_each_has_day_count(self):
        data = _load_build_heatmap_data(days=3)
        for item in data:
            assert "full" in item
            assert "count" in item


class TestLoadErrorDistribution:
    """_load_error_distribution 错误类型分布"""

    def test_returns_dict(self):
        dist = _load_error_distribution()
        assert isinstance(dist, dict)

    def test_known_categories(self):
        dist = _load_error_distribution()
        for cat in ("compile", "link", "platform", "dependency", "toolchain", "runtime"):
            assert cat in dist


class TestLoadKgGrowthData:
    """_load_kg_growth_data KG 增长"""

    def test_returns_list(self):
        data = _load_kg_growth_data()
        assert isinstance(data, list)

    def test_each_has_month_count(self):
        for item in _load_kg_growth_data()[:3]:
            assert "month" in item
            assert "count" in item


class TestBuildHeatmapHtml:
    """_build_heatmap_html 热力图 HTML"""

    def test_empty_data(self):
        html = _build_heatmap_html([])
        assert "暂无数据" in html

    def test_with_data(self):
        data = [{"day": "07-01", "count": 3, "full": "2026-07-01"},
                {"day": "07-02", "count": 0, "full": "2026-07-02"}]
        html = _build_heatmap_html(data)
        assert "热力图" in html
        assert "background:" in html


class TestBuildErrorPieHtml:
    """_build_error_pie_html 饼图 HTML"""

    def test_empty_data(self):
        html = _build_error_pie_html({})
        assert "暂无数据" in html

    def test_with_data(self):
        html = _build_error_pie_html({"compile": 100, "link": 20})
        assert "分布" in html
        assert "compile" in html or "conic-gradient" in html


class TestBuildKgGrowthHtml:
    """_build_kg_growth_html 增长曲线 HTML"""

    def test_empty_data(self):
        html = _build_kg_growth_html([])
        assert "暂无数据" in html

    def test_with_data(self):
        html = _build_kg_growth_html([{"month": "2026-06", "count": 100}])
        assert "增长" in html


class TestBuildAgentTopologyHtml:
    """_build_agent_topology_html Agent 拓扑 HTML"""

    def test_none_topology(self):
        html = _build_agent_topology_html(None)
        assert "暂无" in html

    def test_empty_topology(self):
        html = _build_agent_topology_html({"total": 0, "nodes": []})
        assert "暂无" in html

    def test_with_nodes(self):
        topo = {"total": 1, "by_status": {"success": 1}, "gates_passed": {"G0": 1},
                "gates_total": {"G0": 1}, "nodes": [
                    {"project": "test", "version": "1.0", "status": "success",
                     "build_ok": True, "gates": {"G5": "pass"}, "rework_needed": False,
                     "timestamp": "2026-07-04"}]}
        html = _build_agent_topology_html(topo)
        assert "test" in html or "拓扑" in html


class TestGenerateDashboard:
    """generate_dashboard 仪表盘生成"""

    def test_returns_path(self):
        path = generate_dashboard()
        assert path is not None
        assert os.path.exists(path)
        assert path.endswith(".html")


class TestCmdDashboard:
    """cmd_dashboard CLI"""

    def test_default_output(self, tmp_path):
        output = os.path.join(str(tmp_path), "test.html")
        cmd_dashboard([output])
        assert os.path.exists(output)

    def test_html_content(self, tmp_path):
        output = os.path.join(str(tmp_path), "dash.html")
        cmd_dashboard([output])
        content = open(output).read()
        assert "build_in_cangjie" in content
