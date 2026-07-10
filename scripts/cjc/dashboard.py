"""
cjc/dashboard.py — HTML 构建仪表盘生成器 (编排入口)
=====================================================
基于 SUMMARY.md + build_history.jsonl + archives/ 生成 Web 可视化仪表盘。

输出: archives/dashboard.html

架构 (P0-2 拆分):
  - dashboard_data.py   数据采集层 (8 个 _count_*/_load_* 函数)
  - dashboard_render.py HTML 渲染层 (5 个 _build_*_html + Gantt 常量)
  - dashboard.py        编排入口 (generate_dashboard + cmd_dashboard)
"""
import os
import html
from datetime import datetime
from collections import Counter

from .config import ARCHIVES_DIR
from .utils import print_status
from .event_bus import bus as _event_bus
from .dashboard_data import (
    _count_projects, _count_knowledge, _load_metrics,
    _load_kg_health_metrics, _load_agent_topology,
    _load_build_heatmap_data, _load_error_distribution, _load_kg_growth_data,
    _load_build_gantt_data, _get_project_status,
)
from .dashboard_render import (
    _build_heatmap_html, _build_error_pie_html, _build_kg_growth_html,
    _build_gantt_html, _build_agent_topology_html,
)


_OUTPUT_PATH = os.path.join(ARCHIVES_DIR, "dashboard.html")


def generate_dashboard():
    """生成 HTML 仪表盘"""
    proj_count = _count_projects()
    kv_count, md_count = _count_knowledge()
    build_count, last_build = _load_metrics()

    # 收集项目详情
    projects = []
    if os.path.isdir(ARCHIVES_DIR):
        for ns in sorted(os.listdir(ARCHIVES_DIR)):
            ns_path = os.path.join(ARCHIVES_DIR, ns)
            if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
                continue
            for proj in sorted(os.listdir(ns_path)):
                proj_path = os.path.join(ns_path, proj)
                if not os.path.isdir(proj_path):
                    continue
                statuses = _get_project_status(proj, proj_path)
                projects.append({
                    "id": f"{ns}/{proj}",
                    "statuses": statuses,
                })

    # 构建状态统计
    status_counts = Counter()
    for p in projects:
        for s in p["statuses"]:
            status_counts[s["status"]] += 1

    # 门禁通过率
    gate_pass = Counter()
    gate_total = Counter()
    for p in projects:
        for s in p["statuses"]:
            for g, v in s.get("gates", {}).items():
                gate_total[g] += 1
                if v in ("pass", "passed"):
                    gate_pass[g] += 1

    # A3 知识图谱健康度
    kg_health = _load_kg_health_metrics()

    # B1 Agent 拓扑
    agent_topology = _load_agent_topology()

    # E1 仪表盘增强数据
    heatmap_data = _load_build_heatmap_data(days=30)
    error_dist = _load_error_distribution()
    kg_growth = _load_kg_growth_data()

    # F1 流水线 Gantt
    gantt_data = _load_build_gantt_data()

    # 生成 HTML
    dashboard_html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>build_in_cangjie — 构建仪表盘</title>
<style>
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background:#0d1117; color:#c9d1d9; padding:24px; }}
h1 {{ font-size:24px; color:#58a6ff; margin-bottom:4px; }}
.subtitle {{ color:#8b949e; font-size:13px; margin-bottom:24px; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:16px; margin-bottom:24px; }}
.card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:20px; }}
.card h3 {{ font-size:13px; color:#8b949e; margin-bottom:8px; text-transform:uppercase; letter-spacing:0.5px; }}
.card .value {{ font-size:32px; font-weight:bold; color:#58a6ff; }}
.card .detail {{ font-size:12px; color:#8b949e; margin-top:4px; }}
table {{ width:100%; border-collapse:collapse; }}
th, td {{ padding:10px 14px; text-align:left; border-bottom:1px solid #30363d; font-size:13px; }}
th {{ color:#8b949e; font-weight:600; }}
tr:hover {{ background:#1c2129; }}
.status-success {{ color:#3fb950; }}
.status-failed {{ color:#f85149; }}
.status-partial {{ color:#d29922; }}
.status-registered {{ color:#8b949e; }}
.gate-pass {{ color:#3fb950; }}
.gate-fail {{ color:#f85149; }}
.progress-bar {{ height:6px; background:#30363d; border-radius:3px; overflow:hidden; margin-top:4px; }}
.progress-fill {{ height:100%; background:#238636; border-radius:3px; transition:width .3s; }}
</style>
</head>
<body>
<h1>⚙ build_in_cangjie</h1>
<p class="subtitle">仓颉语言 AI 智能化编译与移植框架 — 构建仪表盘 | {datetime.now().strftime('%Y-%m-%d %H:%M')}</p>

<div class="grid">
  <div class="card">
    <h3>📦 归档项目</h3>
    <div class="value">{proj_count}</div>
    <div class="detail">TPC 仓颉三方库</div>
  </div>
  <div class="card">
    <h3>📚 知识图谱</h3>
    <div class="value">{kv_count}</div>
    <div class="detail">KV + {md_count} MD 条目</div>
  </div>
  <div class="card">
    <h3>🔄 构建次数</h3>
    <div class="value">{build_count}</div>
    <div class="detail">上次: {last_build}</div>
  </div>
  <div class="card">
    <h3>✅ 成功率</h3>
    <div class="value">{status_counts.get('success', 0) / max(sum(status_counts.values()), 1) * 100:.0f}%</div>
    <div class="detail">成功 {status_counts.get('success', 0)} / 总计 {sum(status_counts.values())}</div>
  </div>
</div>

""" + _build_gantt_html(gantt_data) + f"""

<!-- A3 知识图谱健康度量 -->
<h2 style="color:#58a6ff; font-size:18px; margin-bottom:12px;">📊 知识图谱健康度量</h2>
<div class="grid">
  <div class="card">
    <h3>🔍 覆盖率</h3>
    <div class="value" style="color:#d2a8ff;">{kg_health['coverage']['rate']*100 if kg_health else 0:.0f}%</div>
    <div class="detail">最近 {kg_health['coverage']['total_lookups'] if kg_health else 0} 次查询中 {kg_health['coverage']['matched_lookups'] if kg_health else 0} 次命中
    </div>
    <div class="progress-bar"><div class="progress-fill" style="width:{kg_health['coverage']['rate']*100 if kg_health else 0:.0f}%;background:#bc8cff;"></div></div>
  </div>
  <div class="card">
    <h3>📉 衰减率</h3>
    <div class="value" style="color:#ffa657;">{kg_health['decay']['stagnant_ratio']*100 if kg_health else 0:.0f}%</div>
    <div class="detail">共 {kg_health['decay']['total_entries'] if kg_health else 0} 条目 · 活跃 {kg_health['decay']['active_entries'] if kg_health else 0} / 停滞 {kg_health['decay']['stagnant_entries'] if kg_health else 0}
    </div>
    <div class="progress-bar"><div class="progress-fill" style="width:{kg_health['decay']['stagnant_ratio']*100 if kg_health else 0:.0f}%;background:#ffa657;"></div></div>
  </div>
  <div class="card">
    <h3>🎯 准确率</h3>
    <div class="value" style="color:#3fb950;">{kg_health['accuracy']['rate']*100 if kg_health else 0:.0f}%</div>
    <div class="detail">有匹配的构建: 成功 {kg_health['accuracy']['successful_builds'] if kg_health else 0} / 失败 {kg_health['accuracy']['failed_builds'] if kg_health else 0}
    </div>
    <div class="progress-bar"><div class="progress-fill" style="width:{kg_health['accuracy']['rate']*100 if kg_health else 0:.0f}%;background:#3fb950;"></div></div>
  </div>
</div>

<!-- B1 子Agent 拓扑视图 -->
<h2 style="color:#58a6ff; font-size:18px; margin-bottom:12px;">🤖 子Agent 协作拓扑</h2>
<div class="grid">
  <div class="card">
    <h3>子Agent 总数</h3>
    <div class="value">{agent_topology['total'] if agent_topology else 0}</div>
    <div class="detail">已调度子Agent节点</div>
  </div>
  <div class="card">
    <h3>✅ 通过</h3>
    <div class="value" style="color:#3fb950;">{agent_topology['by_status'].get('success', 0) if agent_topology else 0}</div>
    <div class="detail">质量门禁全通过</div>
  </div>
  <div class="card">
    <h3>❌ 失败</h3>
    <div class="value" style="color:#f85149;">{agent_topology['by_status'].get('failed', 0) if agent_topology else 0}</div>
    <div class="detail">需打回重做</div>
  </div>
  <div class="card">
    <h3>🔄 需打回</h3>
    <div class="value" style="color:#d29922;">{sum(1 for n in (agent_topology['nodes'] if agent_topology and agent_topology['nodes'] else []) if n.get('rework_needed'))}</div>
    <div class="detail">G0-G5 不合格项目</div>
  </div>
</div>

""" + _build_agent_topology_html(agent_topology) + f"""

<!-- E1 仪表盘增强面板 -->
<h2 style="color:#58a6ff; font-size:18px; margin-bottom:12px;">📈 构建分析 (E1)</h2>
<div style="display:grid; grid-template-columns:1fr 1fr 1fr; gap:16px; margin-bottom:24px;">
{_build_heatmap_html(heatmap_data)}
{_build_error_pie_html(error_dist)}
{_build_kg_growth_html(kg_growth)}
</div>

<div style="display:grid; grid-template-columns:1fr 1fr; gap:24px; margin-bottom:24px;">
  <div class="card">
    <h3>构建状态分布</h3>
    <table>
      <tr><th>状态</th><th>数量</th><th>占比</th></tr>
""" + "\n".join(
    f"      <tr><td class=\"status-{html.escape(str(s))}\">{html.escape(str(s))}</td><td>{c}</td><td>{c / max(sum(status_counts.values()), 1) * 100:.0f}%</td></tr>"
    for s, c in sorted(status_counts.items(), key=lambda x: -x[1])
) + f"""
    </table>
  </div>
  <div class="card">
    <h3>质量门禁通过率</h3>
    <table>
      <tr><th>门禁</th><th>通过</th><th>总检查</th><th>通过率</th></tr>
""" + "\n".join(
    f"      <tr><td>{html.escape(str(g))}</td><td class=\"gate-pass\">{gate_pass.get(g, 0)}</td><td>{gate_total.get(g, 1)}</td><td>{gate_pass.get(g, 0) / max(gate_total.get(g, 1), 1) * 100:.0f}%</td></tr>"
    for g in sorted(gate_total.keys())
) + """
    </table>
  </div>
</div>

<div class="card" style="margin-bottom:24px;">
  <h3>项目详情</h3>
  <table>
    <tr><th>项目</th><th>版本</th><th>状态</th><th>G0</th><th>G1</th><th>G2</th><th>G3</th><th>G4</th></tr>
""" + "\n".join(
    f"    <tr><td>{html.escape(str(p['id']))}</td>" + "".join(
        f"<td>{html.escape(str(s['version']))}</td><td class=\"status-{html.escape(str(s['status']))}\">{html.escape(str(s['status']))}</td>" +
        "".join(f"<td class=\"{'gate-pass' if gv in ('pass','passed') else 'gate-fail' if gv in ('fail','failed') else ''}\">{html.escape(str(gv))}</td>"
                for gv in (s.get('gates', {}).get(g, '-') for g in ['G0','G1','G2','G3','G4']))
        for s in p['statuses']
    ) + "</tr>"
    for p in projects if p['statuses']
) + """
  </table>
</div>

<p style="text-align:center; color:#484f58; font-size:11px; margin-top:32px;">
  build_in_cangjie Dashboard · 自动生成 · <a href="https://atomgit.com/CodexBai/build_in_cangjie" style="color:#58a6ff;">CodexBai/build_in_cangjie</a>
</p>
</body>
</html>"""

    os.makedirs(os.path.dirname(_OUTPUT_PATH), exist_ok=True)
    with open(_OUTPUT_PATH, 'w', encoding='utf-8') as f:
        f.write(dashboard_html)

    print_status(f"仪表盘已生成: {_OUTPUT_PATH}", "OK")
    print_status(f"在浏览器中打开: file://{os.path.abspath(_OUTPUT_PATH)}", "INFO")
    return _OUTPUT_PATH


def cmd_dashboard(args: list) -> None:
    """CLI 入口: cjc-run.py dashboard [output_path]"""
    output = args[0] if args else None

    global _OUTPUT_PATH
    if output:
        _OUTPUT_PATH = output

    generate_dashboard()


# P0-b Observer 模式: 订阅 build_end 即时重生仪表盘
#   构建结束后无需用户手动重跑 cmd_dashboard, 事件驱动刷新。
#   订阅器自包裹 try/except 避免影响构建主流程。
def _on_build_end(payload):
    try:
        generate_dashboard()
    except Exception as e:
        from .utils import log_json
        log_json("dashboard_warn", {"action": "auto_refresh_on_build_end", "error": str(e)})


_event_bus.subscribe("build_end", _on_build_end)
