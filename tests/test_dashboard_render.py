"""tests/test_dashboard_render.py — cjc.dashboard_render 渲染层测试

覆盖 dashboard_render.py (真实 API):
  - _build_heatmap_html (空/有数据/强度)
  - _build_error_pie_html: 接收 dict {category: count}
  - _build_kg_growth_html: 数据含 month/date/count/total 键
  - _build_gantt_html: 空数据="暂无构建数据"
  - _build_agent_topology_html
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.dashboard_render import (
    _build_heatmap_html, _build_error_pie_html, _build_kg_growth_html,
    _build_gantt_html, _build_agent_topology_html,
)


def test_heatmap_empty():
    assert "暂无数据" in _build_heatmap_html([])


def test_heatmap_with_data():
    data = [{"date": "2026-07-01", "full": "2026-07-01", "count": 5}]
    html = _build_heatmap_html(data)
    assert "构建热力图" in html
    assert "2026-07-01: 5 次构建" in html


def test_heatmap_intensity_capped():
    html = _build_heatmap_html([{"date": "d", "full": "d", "count": 1000}])
    assert "rgba(88, 166, 255, 1.0)" in html or "rgba(88,166,255,1.0)" in html


def test_error_pie_empty():
    assert "暂无数据" in _build_error_pie_html({})


def test_error_pie_with_dict():
    html = _build_error_pie_html({"compile": 5, "link": 3})
    assert "错误类型分布" in html
    assert "compile" in html and "link" in html


def test_error_pie_percentage():
    html = _build_error_pie_html({"x": 3, "y": 1})
    assert "75" in html and "25" in html


def test_kg_growth_empty():
    assert "暂无数据" in _build_kg_growth_html([])


def test_kg_growth_with_data():
    data = [{"month": "2026-07", "count": 10, "total": 100}]
    html = _build_kg_growth_html(data)
    assert "知识图谱增长" in html
    assert "07" in html  # month[-2:]
    assert "10" in html


def test_gantt_empty():
    assert "暂无构建数据" in _build_gantt_html([])


def test_agent_topology_empty():
    html = _build_agent_topology_html({"total": 0, "nodes": []})
    assert "暂无" in html or "无子" in html


def test_agent_topology_with_nodes():
    data = {"total": 2, "nodes": [
        {"project": "t/a", "version": "1.0", "status": "success"}]}
    html = _build_agent_topology_html(data)
    assert "Agent 拓扑" in html
    assert "t/a" in html
