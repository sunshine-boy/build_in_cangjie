"""
cjc/dashboard.py — HTML 构建仪表盘生成器
===========================================
基于 SUMMARY.md + build_history.jsonl + archives/ 生成 Web 可视化仪表盘。

输出: archives/dashboard.html
"""

import os
import json
import sys
from datetime import datetime
from collections import Counter, defaultdict

from .config import PROJECT_ROOT, ARCHIVES_DIR, GRAPH_DIR, DOC_DIR, BUILD_CONTEXT_DIR
from .utils import print_status, format_step, timestamp, load_yaml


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
            except Exception:
                pass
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
    
    # 生成 HTML
    html = f"""<!DOCTYPE html>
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

<div style="display:grid; grid-template-columns:1fr 1fr; gap:24px; margin-bottom:24px;">
  <div class="card">
    <h3>构建状态分布</h3>
    <table>
      <tr><th>状态</th><th>数量</th><th>占比</th></tr>
""" + "\n".join(
    f"      <tr><td class=\"status-{s}\">{s}</td><td>{c}</td><td>{c / max(sum(status_counts.values()), 1) * 100:.0f}%</td></tr>"
    for s, c in sorted(status_counts.items(), key=lambda x: -x[1])
) + f"""
    </table>
  </div>
  <div class="card">
    <h3>质量门禁通过率</h3>
    <table>
      <tr><th>门禁</th><th>通过</th><th>总检查</th><th>通过率</th></tr>
""" + "\n".join(
    f"      <tr><td>{g}</td><td class=\"gate-pass\">{gate_pass.get(g, 0)}</td><td>{gate_total.get(g, 1)}</td><td>{gate_pass.get(g, 0) / max(gate_total.get(g, 1), 1) * 100:.0f}%</td></tr>"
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
    f"    <tr><td>{p['id']}</td>" + "".join(
        f"<td>{s['version']}</td><td class=\"status-{s['status']}\">{s['status']}</td>" + 
        "".join(f"<td class=\"{'gate-pass' if gv in ('pass','passed') else 'gate-fail' if gv in ('fail','failed') else ''}\">{gv}</td>"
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
        f.write(html)
    
    print_status(f"仪表盘已生成: {_OUTPUT_PATH}", "OK")
    print_status(f"在浏览器中打开: file://{os.path.abspath(_OUTPUT_PATH)}", "INFO")
    return _OUTPUT_PATH


def cmd_dashboard(args):
    """CLI 入口: cjc-run.py dashboard [output_path]"""
    output = args[0] if args else None
    
    global _OUTPUT_PATH
    if output:
        _OUTPUT_PATH = output
    
    path = generate_dashboard()
    return path
