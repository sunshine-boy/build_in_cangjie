"""
cjc/dashboard.py — HTML 构建仪表盘生成器
===========================================
基于 SUMMARY.md + build_history.jsonl + archives/ 生成 Web 可视化仪表盘。

输出: archives/dashboard.html
"""

import os
import json
import sys
import html
import yaml
from datetime import datetime
from collections import Counter, defaultdict

from .config import PROJECT_ROOT, ARCHIVES_DIR, GRAPH_DIR, DOC_DIR, BUILD_CONTEXT_DIR
from .utils import print_status, format_step, timestamp, load_yaml, log_json


_OUTPUT_PATH = os.path.join(ARCHIVES_DIR, "dashboard.html")


def _count_projects():
    """统计项目数"""
    count = 0
    if os.path.isdir(ARCHIVES_DIR):
        for ns in os.listdir(ARCHIVES_DIR):
            ns_path = os.path.join(ARCHIVES_DIR, ns)
            if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
                continue
            for proj in os.listdir(ns_path):
                if os.path.isdir(os.path.join(ns_path, proj)):
                    count += 1
    return count


def _count_knowledge():
    """统计知识图谱"""
    kv_count = 0
    md_count = 0
    if os.path.isdir(GRAPH_DIR):
        kv_count = len([f for f in os.listdir(GRAPH_DIR) if f.endswith('.kv')])
    if os.path.isdir(DOC_DIR):
        md_count = len([f for f in os.listdir(DOC_DIR) if f.endswith('.md')])
    return kv_count, md_count


def _load_metrics():
    """加载关键指标"""
    metrics_path = os.path.join(BUILD_CONTEXT_DIR, "metrics", "build_history.jsonl")
    total_builds = 0
    last_build = "N/A"
    
    if os.path.exists(metrics_path):
        with open(metrics_path) as f:
            for line in f:
                total_builds += 1
                last = json.loads(line.strip())
                last_build = last.get("timestamp", "N/A")[:19]
    
    return total_builds, last_build


def _load_kg_health_metrics():
    """加载知识图谱健康度指标 (A3)"""
    try:
        from .kg_health import compute_metrics
        return compute_metrics(lookups_window=50)
    except ImportError as e:
        log_json("dashboard_warn", {"action": "load_kg_health", "error": f"模块导入失败: {e}"})
        return None
    except Exception as e:  # kg_health 内部计算异常不可控, 保留 broad 但加日志
        log_json("dashboard_warn", {"action": "load_kg_health", "error": str(e)})
        return None


def _load_agent_topology():
    """加载 Agent 拓扑数据 (B1)"""
    try:
        from .agent_runner import _agent_task_summary
        return _agent_task_summary()
    except ImportError as e:
        log_json("dashboard_warn", {"action": "load_agent_topology", "error": f"模块导入失败: {e}"})
        return None
    except Exception as e:  # agent_runner 内部异常不可控, 保留 broad 但加日志
        log_json("dashboard_warn", {"action": "load_agent_topology", "error": str(e)})
        return None


# ================================================================
#  E1 仪表盘增强 — 数据加载
# ================================================================

def _load_build_heatmap_data(days=30):
    """加载构建热力图数据 (最近 N 天每天构建次数)

    从 build_history.jsonl 中按天聚合构建次数。

    返回:
        list[dict]: [{"day": "07-01", "count": 3}, ...]
    """
    metrics_path = os.path.join(BUILD_CONTEXT_DIR, "metrics", "build_history.jsonl")
    if not os.path.exists(metrics_path):
        return []

    from datetime import datetime, timedelta, timezone
    import json

    day_counts = defaultdict(int)
    with open(metrics_path) as f:
        for line in f:
            try:
                r = json.loads(line.strip())
                ts = r.get("timestamp", "")
                day = ts[:10] if ts else ""
                if day:
                    day_counts[day] += 1
            except json.JSONDecodeError as e:
                log_json("dashboard_parse_skip", {"action": "build_activity", "error": str(e), "line": line.strip()[:80]})
                continue
            except (OSError, KeyError) as e:
                log_json("dashboard_parse_skip", {"action": "build_activity", "error": str(e)})
                continue

    # 填充最近 N 天
    result = []
    today = datetime.now()
    for i in range(days - 1, -1, -1):
        d = (today - timedelta(days=i)).strftime("%Y-%m-%d")
        result.append({"day": d[5:], "count": day_counts.get(d, 0), "full": d})
    return result


def _load_error_distribution():
    """加载错误类型分布数据

    从 knowledge/graph/index.tsv 按 category 统计。

    返回:
        dict: {"compile": 99, "link": 15, ...}
    """
    try:
        from .kg_index import load_index as _load_index
        entries = _load_index()
        dist = Counter(e.get("category", "unknown") for e in entries)
        return dict(dist.most_common())
    except (ImportError, OSError, ValueError) as e:  # 模块/文件/解析失败 → 降级空分布
        log_json("dashboard_warn", {"action": "load_category_dist", "error": str(e)})
        return {}


def _load_kg_growth_data():
    """加载知识图谱增长曲线数据

    通过检查 knowledge/graph/*.kv 文件的创建时间推断增长趋势。

    返回:
        list[dict]: [{"month": "2026-01", "count": 10}, ...]
    """
    if not os.path.isdir(GRAPH_DIR):
        return []

    from datetime import datetime

    month_counts = defaultdict(int)
    for fn in os.listdir(GRAPH_DIR):
        if fn.endswith(".kv") and not fn.startswith("_"):
            try:
                fpath = os.path.join(GRAPH_DIR, fn)
                ctime = os.path.getctime(fpath)
                month = datetime.fromtimestamp(ctime).strftime("%Y-%m")
                month_counts[month] += 1
            except OSError as e:
                log_json("dashboard_parse_skip", {"action": "kg_growth", "file": fn, "error": str(e)})
                continue
            except (ValueError, OverflowError) as e:
                log_json("dashboard_parse_skip", {"action": "kg_growth", "file": fn, "error": f"时间戳无效: {e}"})
                continue

    if not month_counts:
        # 回退: 按分类名推断
        return [{"month": "2026-06", "count": len([f for f in os.listdir(GRAPH_DIR) if f.endswith('.kv')])}]

    result = [{"month": m, "count": c} for m, c in sorted(month_counts.items())]
    # 累计
    cumulative = 0
    for r in result:
        cumulative += r["count"]
        r["cumulative"] = cumulative
    return result


def _build_heatmap_html(heatmap_data):
    """生成构建热力图 HTML"""
    if not heatmap_data:
        return '<div class="card" style="margin-bottom:16px;"><h3>🔥 构建热力图</h3><p style="color:#8b949e;">暂无数据</p></div>'

    max_count = max(r["count"] for r in heatmap_data) or 1
    cells = ""
    for r in heatmap_data:
        intensity = min(100, int(r["count"] / max_count * 100))
        color = f"rgba(88, 166, 255, {max(0.1, intensity / 100)})"
        title = f"{r['full']}: {r['count']} 次构建"
        cells += f'<div style="width:14px;height:14px;margin:1px;border-radius:2px;background:{color};" title="{title}"></div>'

    return f"""
<div class="card" style="margin-bottom:16px;">
  <h3 style="margin-bottom:8px;">🔥 构建热力图 (近 {len(heatmap_data)} 天)</h3>
  <div style="display:flex;flex-wrap:wrap;">{cells}</div>
  <div style="display:flex;gap:8px;margin-top:8px;font-size:11px;color:#8b949e;">
    <span>低</span>
    <div style="width:14px;height:14px;border-radius:2px;background:rgba(88,166,255,0.1);"></div>
    <div style="width:14px;height:14px;border-radius:2px;background:rgba(88,166,255,0.3);"></div>
    <div style="width:14px;height:14px;border-radius:2px;background:rgba(88,166,255,0.5);"></div>
    <div style="width:14px;height:14px;border-radius:2px;background:rgba(88,166,255,0.8);"></div>
    <span>高</span>
  </div>
</div>"""


def _build_error_pie_html(error_dist):
    """生成错误类型分布饼图 HTML (CSS 饼图)"""
    if not error_dist:
        return '<div class="card" style="margin-bottom:16px;"><h3>📊 错误类型分布</h3><p style="color:#8b949e;">暂无数据</p></div>'

    total = sum(error_dist.values()) or 1
    colors = ["#58a6ff", "#3fb950", "#d29922", "#f85149", "#bc8cff", "#ffa657"]
    conic_parts = []
    legend = []
    start_deg = 0

    for i, (cat, count) in enumerate(error_dist.items()):
        pct = count / total * 100
        end_deg = start_deg + pct * 3.6
        color = colors[i % len(colors)]
        conic_parts.append(f"{color} {start_deg:.1f}deg {end_deg:.1f}deg")
        legend.append(
            f'<div style="display:flex;align-items:center;gap:6px;font-size:12px;margin:2px 0;">'
            f'<div style="width:10px;height:10px;border-radius:2px;background:{color};"></div>'
            f'<span>{html.escape(str(cat))}: {count} ({pct:.0f}%)</span></div>'
        )
        start_deg = end_deg

    return f"""
<div class="card" style="margin-bottom:16px;">
  <h3 style="margin-bottom:8px;">📊 错误类型分布</h3>
  <div style="display:flex;align-items:center;gap:16px;">
    <div style="width:120px;height:120px;border-radius:50%;background:conic-gradient({', '.join(conic_parts)});"></div>
    <div>{''.join(legend)}</div>
  </div>
</div>"""


def _build_kg_growth_html(growth_data):
    """生成知识图谱增长曲线 HTML (CSS 柱状图)"""
    if not growth_data:
        return '<div class="card" style="margin-bottom:16px;"><h3>📈 知识图谱增长</h3><p style="color:#8b949e;">暂无数据</p></div>'

    max_count = max(r.get("cumulative", r["count"]) for r in growth_data) or 1
    bars = ""
    for r in growth_data:
        val = r.get("cumulative", r["count"])
        height = max(4, int(val / max_count * 80))
        label = r["month"][-2:]
        bars += f'<div style="display:flex;flex-direction:column;align-items:center;gap:2px;flex:1;">' \
                f'<div style="width:100%;max-width:24px;height:{height}px;background:#58a6ff;border-radius:2px 2px 0 0;" ' \
                f'title="{r["month"]}: {val} 条"></div>' \
                f'<span style="font-size:9px;color:#8b949e;">{label}</span></div>'

    return f"""
<div class="card" style="margin-bottom:16px;">
  <h3 style="margin-bottom:8px;">📈 知识图谱增长</h3>
  <div style="display:flex;align-items:flex-end;height:100px;gap:2px;">{bars}</div>
</div>"""


# ================================================================
#  F1 流水线 Gantt 图 — 最近构建步骤耗时
# ================================================================

_STEP_ORDER = ["Step1", "Step2", "Step2.5", "Step3", "Step4",
               "Step5", "Step6", "Step7", "Step8", "Step9", "Step10"]
_STEP_COLORS = {
    "Step1": "#58a6ff", "Step2": "#3fb950", "Step2.5": "#d29922",
    "Step3": "#f0883e", "Step4": "#f85149", "Step5": "#bc8cff",
    "Step6": "#79c0ff", "Step7": "#ffa657", "Step8": "#56d364",
    "Step9": "#e3b341", "Step10": "#778899",
}


def _load_build_gantt_data():
    """加载最近一次构建的步骤耗时, 用于 Gantt 图"""
    metrics_path = os.path.join(BUILD_CONTEXT_DIR, "metrics", "build_history.jsonl")
    if not os.path.exists(metrics_path):
        return None
    last = None
    with open(metrics_path) as f:
        for line in f:
            try:
                r = json.loads(line.strip())
                if r.get("steps"):
                    last = r
            except json.JSONDecodeError as e:
                log_json("dashboard_parse_skip", {"action": "build_gantt", "error": str(e), "line": line.strip()[:80]})
                continue
            except (OSError, KeyError) as e:
                log_json("dashboard_parse_skip", {"action": "build_gantt", "error": str(e)})
                continue
    if not last:
        return None
    steps_data = [{"name": sk, "duration": last["steps"][sk]}
                  for sk in _STEP_ORDER if sk in last.get("steps", {})]
    return {
        "project": last.get("project", "?"),
        "version": last.get("version", "?"),
        "steps": steps_data,
        "total": last.get("total_duration", 0),
        "timestamp": last.get("timestamp", "")[:19],
    }


def _build_gantt_html(gantt_data):
    """生成流水线 Gantt 图 HTML"""
    if not gantt_data or not gantt_data.get("steps"):
        return '<div class="card" style="margin-bottom:16px;"><h3>🏗 流水线 Gantt</h3><p style="color:#8b949e;">暂无构建数据</p></div>'
    max_dur = max(s["duration"] for s in gantt_data["steps"]) or 1
    rows = ""
    for s in gantt_data["steps"]:
        pct = s["duration"] / max_dur * 100
        color = _STEP_COLORS.get(s["name"], "#58a6ff")
        name_short = s["name"].replace("Step", "S")
        rows += f"""
    <div style="display:flex;align-items:center;gap:8px;margin:4px 0;font-size:12px;">
      <div style="width:40px;color:#8b949e;text-align:right;">{name_short}</div>
      <div style="flex:1;height:18px;background:#1c2129;border-radius:3px;overflow:hidden;">
        <div style="height:100%;width:{pct:.0f}%;background:{color};border-radius:3px;" title="{s['name']}: {s['duration']}s"></div>
      </div>
      <div style="width:50px;color:#c9d1d9;">{s['duration']:.1f}s</div>
    </div>"""
    return f"""
<div class="card" style="margin-bottom:16px;">
  <h3 style="margin-bottom:4px;">🏗 流水线 Gantt — {gantt_data['project']} v{gantt_data['version']}</h3>
  <div style="font-size:11px;color:#8b949e;margin-bottom:8px;">最近: {gantt_data['timestamp']} | 总耗时: {gantt_data['total']:.0f}s</div>
  {rows}
</div>"""


def _get_project_status(project_id, proj_path):
    """获取项目构建状态"""
    statuses = []
    for ver in os.listdir(proj_path):
        ver_path = os.path.join(proj_path, ver)
        if not os.path.isdir(ver_path):
            continue
        manifest = os.path.join(ver_path, "manifest.yaml")
        if os.path.exists(manifest):
            try:
                m = load_yaml(manifest)
                statuses.append({
                    "version": ver,
                    "status": m.get("build_status", "unknown"),
                    "gates": m.get("quality_gates", {}),
                })
            except (OSError, yaml.YAMLError) as e:
                log_json("dashboard_warn", {"action": "load_manifest_status", "project": project_id, "error": str(e)})
    return statuses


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


def _build_agent_topology_html(topology):
    """生成 Agent 拓扑树 HTML (B1)"""
    if not topology or topology["total"] == 0:
        return '<div class="card" style="margin-bottom:24px;"><p style="color:#8b949e;">暂无子Agent任务数据</p></div>'

    nodes = topology["nodes"]
    if not nodes:
        return '<div class="card" style="margin-bottom:24px;"><p style="color:#8b949e;">无 Agent 节点</p></div>'

    # 按会话 (天) 分组
    sessions = {}
    for n in nodes:
        day = n.get("timestamp", "?")[:10]
        sessions.setdefault(day, []).append(n)

    # 门禁通过率条形图
    gates_html = ""
    gates_p = topology.get("gates_passed", {})
    gates_t = topology.get("gates_total", {})
    gates_items = []
    for gk in ["G0", "G1", "G2", "G3", "G4", "G5"]:
        p = gates_p.get(gk, 0)
        t = gates_t.get(gk, 1)
        pct = p / max(t, 1) * 100
        gates_items.append((gk, p, t, pct))

    if any(t > 0 for _, _, t, _ in gates_items):
        rows = "\n".join(
            f'<tr><td>{gk}</td><td>{p}/{t}</td><td><div class="progress-bar"><div class="progress-fill" style="width:{pct:.0f}%;background:#58a6ff;"></div></div></td></tr>'
            for gk, p, t, pct in gates_items if t > 0
        )
        gates_html = f"""
  <div class="card" style="margin-bottom:16px;">
    <h3 style="margin-bottom:12px;">🛡️ 门禁通过率</h3>
    <table><tr><th>门禁</th><th>通过/总</th><th>通过率</th></tr>
    {rows}
    </table>
  </div>"""

    # 拓扑树 (按会话分组)
    tree_items = ""
    for day, day_nodes in sorted(sessions.items(), reverse=True)[:5]:
        tree_items += f'<div class="agent-session" style="margin-bottom:12px;">'
        tree_items += f'<div style="color:#8b949e; font-size:12px; margin-bottom:4px;">📋 {day}</div>'

        for ni, n in enumerate(day_nodes):
            proj = f"{n['project']} v{n['version']}"
            status = n["status"]
            build_ok = n.get("build_ok", False)
            g5 = n.get("gates", {}).get("G5", "?")

            # 状态 CSS class
            status_cls = "status-success" if status == "success" else "status-failed" if status == "failed" else ""
            g5_cls = "gate-pass" if g5 == "pass" else "gate-fail" if g5 == "fail" else ""

            # 构建图标
            build_icon = "✅" if build_ok else "❌"

            # 树形缩进
            indent = "&nbsp;&nbsp;&nbsp;"
            connector = "├─ " if ni < len(day_nodes) - 1 else "└─ "

            tree_items += f"""
    <div style="padding:8px 12px; margin:4px 0; background:#1c2129; border-left:3px solid {'#3fb950' if status=='success' else '#f85149'}; border-radius:4px;">
      <div><span class="{status_cls}">{connector}{status}</span> <strong>{proj}</strong> <span class="status-{status}">{'🔄 需打回' if n.get('rework_needed') else ''}</span></div>
      <div style="font-size:12px; color:#8b949e; margin-top:4px;">&nbsp;&nbsp;&nbsp;├─ 构建: {build_icon}</div>
      <div style="font-size:12px; color:#8b949e;">&nbsp;&nbsp;&nbsp;└─ G5: <span class="{g5_cls}">{g5}</span></div>
    </div>"""

        tree_items += "</div>"

    return f"""
<div class="card" style="margin-bottom:24px;">
  <h3 style="margin-bottom:8px;">🌳 Agent 拓扑树</h3>
  {gates_html}
  {tree_items}
</div>"""


def cmd_dashboard(args):
    """CLI 入口: cjc-run.py dashboard [output_path]"""
    output = args[0] if args else None
    
    global _OUTPUT_PATH
    if output:
        _OUTPUT_PATH = output
    
    path = generate_dashboard()
    return path
