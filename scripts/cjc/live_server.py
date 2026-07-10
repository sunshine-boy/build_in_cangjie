"""
cjc/live_server.py — 实时构建监控服务 (SSE)
=============================================
基于 Python 标准库的轻量级 HTTP/SSE 服务器。

用法:
  cjc-run.py serve                    启动监控服务 (默认 http://localhost:8765)
  cjc-run.py serve --port=9999        自定义端口
  cjc-run.py serve --poll=5           数据轮询间隔(秒)

架构:
  /           → 实时仪表盘 HTML (内嵌 SSE 客户端)
  /events     → Server-Sent Events 推送 (构建状态/测试/指标)
  /api/status → JSON API

数据源:
  - archives/ 项目状态 (manifest.yaml)
  - knowledge/graph/index.tsv 知识图谱条目数
  - build_context/metrics/build_history.jsonl 构建耗时
"""

import os
import sys
import json
import time
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

from .config import PROJECT_ROOT, ARCHIVES_DIR, GRAPH_DIR, DOC_DIR, BUILD_CONTEXT_DIR
from .utils import timestamp, log_json
from .event_bus import bus as _event_bus


# ================================================================
#  数据采集
# ================================================================

def _collect_snapshot():
    """采集当前工程状态快照"""
    # 项目统计
    projects = 0
    builds_total = 0
    builds_success = 0
    manifest_dirs = []

    if os.path.isdir(ARCHIVES_DIR):
        for ns in sorted(os.listdir(ARCHIVES_DIR)):
            ns_path = os.path.join(ARCHIVES_DIR, ns)
            if not os.path.isdir(ns_path) or ns.startswith(".") or ns == "standard":
                continue
            for proj in sorted(os.listdir(ns_path)):
                proj_dir = os.path.join(ns_path, proj)
                if not os.path.isdir(proj_dir):
                    continue
                for ver in sorted(os.listdir(proj_dir)):
                    ver_dir = os.path.join(proj_dir, ver)
                    manifest = os.path.join(ver_dir, "manifest.yaml")
                    if os.path.isfile(manifest):
                        projects += 1
                        manifest_dirs.append(ver_dir)

    # 知识图谱
    kv_count = 0
    if os.path.isdir(GRAPH_DIR):
        kv_count = len([f for f in os.listdir(GRAPH_DIR) if f.endswith('.kv')])

    # 构建历史
    metrics_dir = os.path.join(BUILD_CONTEXT_DIR, "metrics")
    history_path = os.path.join(metrics_dir, "build_history.jsonl")
    recent_builds = []
    if os.path.isfile(history_path):
        try:
            with open(history_path) as f:
                lines = f.readlines()
            builds_total = len(lines)
            for line in lines[-10:]:
                record = json.loads(line.strip())
                recent_builds.append(record)
                if record.get("build_status") == "success":
                    builds_success += 1
        except (OSError, ValueError) as e:
            log_json("live_server_warn", {"action": "parse_recent_builds", "error": str(e)})

    # 构建上下文 (当前进行中的构建)
    active_contexts = []
    if os.path.isdir(BUILD_CONTEXT_DIR):
        for fname in sorted(os.listdir(BUILD_CONTEXT_DIR)):
            if fname.startswith(".build-context-"):
                ctx_file = os.path.join(BUILD_CONTEXT_DIR, fname)
                try:
                    ctx = {}
                    with open(ctx_file) as f:
                        for line in f:
                            if "=" in line:
                                k, v = line.strip().split("=", 1)
                                ctx[k.strip()] = v.strip()
                    active_contexts.append(ctx)
                except (OSError, ValueError) as e:
                    log_json("live_server_warn", {"action": "parse_ctx", "file": fname, "error": str(e)})

    # 测试统计
    test_passed = 0
    test_failed = 0
    # 尝试从最近构建中提取
    for b in recent_builds:
        if "tests" in b:
            test_passed += b["tests"].get("passed", 0)
            test_failed += b["tests"].get("failed", 0)

    return {
        "timestamp": timestamp(),
        "projects": projects,
        "knowledge_entries": kv_count,
        "builds_total": builds_total,
        "builds_success": builds_success,
        "success_rate": round(builds_success / max(builds_total, 1) * 100, 1),
        "active_contexts": len(active_contexts),
        "recent_builds": [
            {
                "project": b.get("project_id", "?"),
                "version": b.get("version", "?"),
                "status": b.get("build_status", "?"),
                "duration": b.get("duration_seconds", 0),
            }
            for b in recent_builds[-5:]
        ],
        "tests": {
            "passed": test_passed,
            "failed": test_failed,
            "total": test_passed + test_failed,
        },
        "live": True,
    }


# ================================================================
#  HTML 仪表盘 (内嵌 SSE)
# ================================================================

LIVE_HTML = """\
<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>build_in_cangjie · 实时仪表盘</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
       background: #0d1117; color: #c9d1d9; min-height: 100vh; padding: 20px; }
.header { text-align: center; padding: 30px 0 40px; }
.header h1 { font-size: 28px; color: #f0883e; margin-bottom: 8px; }
.header p { color: #8b949e; font-size: 14px; }
.status-dot { display: inline-block; width: 10px; height: 10px;
              border-radius: 50%; margin-right: 8px;
              background: #3fb950; animation: pulse 2s infinite; }
@keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.3} }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
         gap: 16px; max-width: 1100px; margin: 0 auto 30px; }
.card { background: #161b22; border: 1px solid #30363d; border-radius: 8px;
        padding: 20px; text-align: center; }
.card .value { font-size: 36px; font-weight: 700; color: #f0883e; }
.card .label { font-size: 13px; color: #8b949e; margin-top: 6px; }
.card .extra { font-size: 12px; color: #58a6ff; margin-top: 4px; }
.build-list { max-width: 1100px; margin: 0 auto; background: #161b22;
              border: 1px solid #30363d; border-radius: 8px; padding: 20px; }
.build-list h2 { font-size: 18px; margin-bottom: 14px; color: #f0883e; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; padding: 8px 12px; font-size: 12px;
     color: #8b949e; border-bottom: 1px solid #30363d; }
td { padding: 8px 12px; font-size: 13px; border-bottom: 1px solid #21262d; }
.status-success { color: #3fb950; }
.status-failed { color: #f85149; }
.status-building { color: #d29922; }
.footer { text-align: center; padding: 30px; color: #484f58; font-size: 12px; }
#update-time { color: #58a6ff; }
</style>
</head>
<body>
<div class="header">
  <h1><span class="status-dot" id="live-dot"></span>build_in_cangjie · 实时仪表盘</h1>
  <p>上次更新: <span id="update-time">连接中...</span> | 仓颉 SDK 1.0.5 LTS</p>
</div>

<div class="stats" id="stats">
  <div class="card"><div class="value" id="val-projects">—</div><div class="label">项目</div></div>
  <div class="card"><div class="value" id="val-kb">—</div><div class="label">知识图谱</div></div>
  <div class="card"><div class="value" id="val-builds">—</div><div class="label">构建总次数</div><div class="extra" id="val-rate"></div></div>
  <div class="card"><div class="value" id="val-active">—</div><div class="label">活跃上下文</div></div>
  <div class="card"><div class="value" id="val-tests">—</div><div class="label">测试 (最近)</div></div>
</div>

<div class="build-list">
  <h2>最近构建</h2>
  <table>
    <thead><tr><th>项目</th><th>版本</th><th>状态</th><th>耗时</th></tr></thead>
    <tbody id="recent-builds"><tr><td colspan="4" style="text-align:center;color:#8b949e">等待数据...</td></tr></tbody>
  </table>
</div>

<div class="footer">
  build_in_cangjie v10.0 · SSE 实时推送 · <span id="conn-status">连接中</span>
</div>

<script>
const evtSource = new EventSource('/events');

evtSource.onmessage = function(e) {
    const data = JSON.parse(e.data);
    updateDashboard(data);
    document.getElementById('update-time').textContent = data.timestamp;
    document.getElementById('conn-status').textContent = '已连接';
};

evtSource.onerror = function() {
    document.getElementById('conn-status').textContent = '重连中...';
    document.getElementById('live-dot').style.background = '#f85149';
};

evtSource.onopen = function() {
    document.getElementById('live-dot').style.background = '#3fb950';
};

function updateDashboard(d) {
    document.getElementById('val-projects').textContent = d.projects;
    document.getElementById('val-kb').textContent = d.knowledge_entries;
    document.getElementById('val-builds').textContent = d.builds_total;
    document.getElementById('val-rate').textContent = '成功率 ' + d.success_rate + '%';
    document.getElementById('val-active').textContent = d.active_contexts;
    document.getElementById('val-tests').textContent = d.tests ? d.tests.passed + '/' + d.tests.total : '—';

    var rows = '';
    if (d.recent_builds && d.recent_builds.length > 0) {
        d.recent_builds.forEach(function(b) {
            var cls = b.status === 'success' ? 'status-success' :
                      b.status === 'failed' ? 'status-failed' : 'status-building';
            var dur = b.duration ? (b.duration.toFixed(1) + 's') : '—';
            rows += '<tr><td>' + b.project + '</td><td>' + b.version +
                    '</td><td class="' + cls + '">' + b.status +
                    '</td><td>' + dur + '</td></tr>';
        });
    } else {
        rows = '<tr><td colspan="4" style="text-align:center;color:#8b949e">暂无构建记录</td></tr>';
    }
    document.getElementById('recent-builds').innerHTML = rows;
}
</script>
</body>
</html>"""


# ================================================================
#  HTTP 请求处理器
# ================================================================

class LiveHandler(BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        """抑制默认日志"""
        pass

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/" or parsed.path == "/index.html":
            self._serve_html()
        elif parsed.path == "/events":
            self._serve_sse()
        elif parsed.path == "/api/status":
            self._serve_json_api()
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")

    def _serve_html(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(LIVE_HTML.encode("utf-8"))

    def _serve_sse(self):
        """Server-Sent Events 端点

        P0-b Observer 模式: 订阅 EventBus 事件即时推送, 无事件时按 interval 兜底重采。
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()

        # 获取 poll_interval (通过server属性)
        interval = getattr(self.server, "poll_interval", 5)

        # 事件信号: EventBus 回调中 set, SSE 循环 wait(timeout) 即时响应
        event_signal = threading.Event()
        subscribed_types = ["build_start", "step_start", "step_end", "step_error", "build_end"]

        def _on_event(payload):
            event_signal.set()

        for t in subscribed_types:
            _event_bus.subscribe(t, _on_event)

        try:
            while True:
                snapshot = _collect_snapshot()
                data = json.dumps(snapshot, ensure_ascii=False)
                msg = f"data: {data}\n\n"
                self.wfile.write(msg.encode("utf-8"))
                self.wfile.flush()
                # 等待事件到来 (即时响应) 或 interval 兜底超时 (无事件时仍刷新)
                event_signal.wait(timeout=interval)
                event_signal.clear()
        except (BrokenPipeError, ConnectionResetError):
            pass  # 客户端断开
        finally:
            for t in subscribed_types:
                _event_bus.unsubscribe(t, _on_event)

    def _serve_json_api(self):
        """JSON API 端点"""
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        data = json.dumps(_collect_snapshot(), ensure_ascii=False)
        self.wfile.write(data.encode("utf-8"))


# ================================================================
#  CLI
# ================================================================

def start_server(port=8765, poll_interval=5):
    """启动实时监控服务"""
    server = HTTPServer(("0.0.0.0", port), LiveHandler)
    server.poll_interval = poll_interval  # 附加属性

    print(f"""
══════════════════════════════════════════════════════
  build_in_cangjie · 实时监控服务
══════════════════════════════════════════════════════
  🔗 仪表盘:  http://localhost:{port}
  📡 SSE:     http://localhost:{port}/events
  📊 API:     http://localhost:{port}/api/status
  ⏱️ 刷新间隔: {poll_interval}s
══════════════════════════════════════════════════════
  按 Ctrl+C 停止服务
""")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n⏹  服务已停止")
        server.shutdown()


def cmd_serve(args: list) -> None:
    """CLI 入口: cjc-run.py serve [--port=N] [--poll=N] [--install|--uninstall|--status]"""
    # P2-14: 服务管理
    if any(a in args for a in ("--install", "--uninstall", "--status")):
        from .live_server_service import ensure_serve_cmd_enhanced
        ensure_serve_cmd_enhanced(args)
        return

    port = 8765
    poll = 5

    for arg in args:
        if arg.startswith("--port="):
            port = int(arg.split("=", 1)[1])
        elif arg.startswith("--poll="):
            poll = int(arg.split("=", 1)[1])

    start_server(port=port, poll_interval=poll)
