"""
cjc/dashboard_render.py — 仪表盘 HTML 渲染层
=============================================
从 dashboard.py 拆分 (P0-2): 5 个 _build_*_html 渲染函数 + 2 个 Gantt 常量。
纯 HTML 生成, 零数据加载。被 dashboard.py 编排入口调用。

依赖: L0 (仅 html 标准库)
"""
import html


# ─── F1 流水线 Gantt 常量 ──────────────────────────────────────
_STEP_ORDER = ["Step1", "Step2", "Step2.5", "Step3", "Step4",
               "Step5", "Step6", "Step7", "Step8", "Step9", "Step10"]
_STEP_COLORS = {
    "Step1": "#58a6ff", "Step2": "#3fb950", "Step2.5": "#d29922",
    "Step3": "#f0883e", "Step4": "#f85149", "Step5": "#bc8cff",
    "Step6": "#79c0ff", "Step7": "#ffa657", "Step8": "#56d364",
    "Step9": "#e3b341", "Step10": "#778899",
}


# ─── E1 增强面板渲染 ───────────────────────────────────────────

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

            status_cls = "status-success" if status == "success" else "status-failed" if status == "failed" else ""
            g5_cls = "gate-pass" if g5 == "pass" else "gate-fail" if g5 == "fail" else ""
            build_icon = "✅" if build_ok else "❌"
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
