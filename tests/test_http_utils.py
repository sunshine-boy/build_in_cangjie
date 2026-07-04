"""tests/test_http_utils.py — P2-4 HTTP 工具函数测试

验证 http_get/http_put/http_head 的:
  - 统一 User-Agent / 超时
  - 5xx 重试, 4xx 不重试
  - 404 在 http_head 中正确返回 exists=False
  - 网络错误返回结构化结果
"""
import os
import sys
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.utils import http_get, http_put, http_head


# ============================================================
#  测试用 HTTP server (端口随机, 每个测试独立)
# ============================================================

class _TestHandler(BaseHTTPRequestHandler):
    """可配置响应的测试 HTTP handler
    
    通过 server.test_config 控制行为:
      {"status": 200, "body": b"...", "headers": {...}}
      {"status": 500}  # 触发重试
      {"status_sequence": [500, 200], "body": b"ok"}  # 首次 500 重试后 200
    """
    def log_message(self, *args):
        pass  # 静默

    def _handle(self, method):
        # 所有路径统一先自增请求计数
        self.server.request_count += 1
        config = self.server.test_config
        if "status_sequence" in config:
            seq = config["status_sequence"]
            idx = self.server.request_count - 1
            status = seq[min(idx, len(seq) - 1)]
        else:
            status = config.get("status", 200)
        body = config.get("body", b"")
        self.send_response(status)
        for k, v in config.get("headers", {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if method != "HEAD" and body:
            self.wfile.write(body)

    def do_GET(self):
        self._handle("GET")

    def do_PUT(self):
        self._handle("PUT")

    def do_HEAD(self):
        self._handle("HEAD")


@pytest.fixture
def http_server():
    """启动测试 HTTP server, 返回 (base_url, server)"""
    server = HTTPServer(("127.0.0.1", 0), _TestHandler)
    server.test_config = {"status": 200, "body": b"hello"}
    server.request_count = 0
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    yield base_url, server
    server.shutdown()


class TestHttpGet:
    """http_get"""

    def test_success(self, http_server):
        base, server = http_server
        server.test_config = {"status": 200, "body": b"hello world"}
        r = http_get(f"{base}/foo", timeout=5, retries=0)
        assert r["success"] is True
        assert r["status"] == 200
        assert r["data"] == b"hello world"

    def test_404_no_retry(self, http_server):
        base, server = http_server
        server.test_config = {"status": 404}
        server.request_count = 0
        r = http_get(f"{base}/missing", timeout=5, retries=2)
        assert r["success"] is False
        assert r["status"] == 404
        # 4xx 不重试, 只请求 1 次
        assert server.request_count == 1

    def test_500_retry_then_succeed(self, http_server):
        base, server = http_server
        server.test_config = {"status_sequence": [500, 200], "body": b"ok"}
        server.request_count = 0
        r = http_get(f"{base}/flaky", timeout=5, retries=2)
        assert r["success"] is True
        assert r["data"] == b"ok"
        assert server.request_count == 2  # 首次 500, 重试 200

    def test_user_agent_sent(self, http_server):
        base, server = http_server
        captured = {}

        class UAHandler(_TestHandler):
            def _handle(self, method):
                captured["ua"] = self.headers.get("User-Agent", "")
                super()._handle(method)

        server.RequestHandlerClass = UAHandler
        server.test_config = {"status": 200, "body": b"ok"}
        http_get(f"{base}/ua", timeout=5, retries=0)
        assert captured["ua"] == "build_in_cangjie/1.0"


class TestHttpHead:
    """http_head"""

    def test_exists_200(self, http_server):
        base, server = http_server
        server.test_config = {"status": 200}
        r = http_head(f"{base}/exists", timeout=5, retries=0)
        assert r["success"] is True
        assert r["exists"] is True

    def test_not_found_404(self, http_server):
        base, server = http_server
        server.test_config = {"status": 404}
        r = http_head(f"{base}/missing", timeout=5, retries=0)
        assert r["success"] is True  # 404 是合法响应
        assert r["exists"] is False
        assert r["status"] == 404


class TestHttpPut:
    """http_put"""

    def test_put_success(self, http_server):
        base, server = http_server
        server.test_config = {"status": 200}
        r = http_put(f"{base}/upload", b"payload-data", timeout=5, retries=0)
        assert r["success"] is True
        assert r["status"] == 200

    def test_put_500_retry(self, http_server):
        base, server = http_server
        server.test_config = {"status_sequence": [500, 200]}
        server.request_count = 0
        r = http_put(f"{base}/flaky", b"data", timeout=5, retries=2)
        assert r["success"] is True
        assert server.request_count == 2


class TestHttpErrors:
    """网络错误处理"""

    def test_connection_refused(self):
        # 连接未监听端口, 必失败
        r = http_get("http://127.0.0.1:1/x", timeout=2, retries=0)
        assert r["success"] is False
        assert r["status"] == 0
        assert r["error"]  # 有错误信息
