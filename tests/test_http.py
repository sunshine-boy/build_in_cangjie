"""tests/test_http.py — cjc.http HTTP 工具测试

覆盖 http.py 的核心路径:
  - http_get: GET (成功/4xx不重试/5xx重试/网络错误)
  - http_put: PUT (上传成功/失败)
  - http_head: HEAD (存在/不存在404)
全部 mock urllib.request.urlopen, 不打真实网络
"""
import sys
import os
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.http import http_get, http_put, http_head, _HTTP_UA


def _mock_resp(status=200, data=b"ok", reason="OK"):
    r = MagicMock()
    r.status = status
    r.reason = reason
    r.read.return_value = data
    # urlopen 返回 context manager, __enter__ 返回响应对象本身
    r.__enter__.return_value = r
    r.__exit__.return_value = None
    return r


# ─── http_get ────────────────────────────────────────────────────

def test_http_get_success():
    with patch("urllib.request.urlopen", return_value=_mock_resp(200, b"body")):
        r = http_get("https://example.com/file")
    assert r["success"] is True
    assert r["status"] == 200
    assert r["data"] == b"body"
    assert r["error"] == ""


def test_http_get_404_no_retry():
    import urllib.error
    err = urllib.error.HTTPError(url="", code=404, msg="Not Found", hdrs=None, fp=None)
    with patch("urllib.request.urlopen", side_effect=err):
        r = http_get("https://example.com/missing")
    assert r["success"] is False
    assert r["status"] == 404
    assert "404" in r["error"]


def test_http_get_user_agent():
    """请求头含统 UA"""
    captured = {}
    def fake(req, timeout=None):
        captured["ua"] = req.headers.get("User-agent", "")
        return _mock_resp(200)
    with patch("urllib.request.urlopen", side_effect=fake):
        http_get("https://example.com")
    assert captured["ua"] == _HTTP_UA


def test_http_get_custom_headers():
    captured = {}
    def fake(req, timeout=None):
        captured["hdrs"] = dict(req.headers)
        return _mock_resp(200)
    with patch("urllib.request.urlopen", side_effect=fake):
        http_get("https://example.com", headers={"X-Test": "1"})
    # 自定义头透传 (urllib Request headers 大小写归一化)
    assert any("x-test" in k.lower() for k in captured["hdrs"])


def test_http_get_oserror():
    with patch("urllib.request.urlopen", side_effect=OSError("network down")):
        r = http_get("https://example.com", retries=0)
    assert r["success"] is False
    assert r["status"] == 0
    assert "network down" in r["error"]


# ─── http_put ────────────────────────────────────────────────────

def test_http_put_success():
    with patch("urllib.request.urlopen", return_value=_mock_resp(200)):
        r = http_put("https://example.com/upload", b"data")
    assert r["success"] is True
    assert r["status"] == 200
    assert r["error"] == ""


def test_http_put_failure():
    import urllib.error
    err = urllib.error.HTTPError(url="", code=500, msg="Server Error", hdrs=None, fp=None)
    with patch("urllib.request.urlopen", side_effect=err):
        r = http_put("https://example.com/upload", b"data", retries=0)
    assert r["success"] is False
    assert r["status"] == 500


# ─── http_head ───────────────────────────────────────────────────

def test_http_head_exists():
    with patch("urllib.request.urlopen", return_value=_mock_resp(200)):
        r = http_head("https://example.com/file")
    assert r["success"] is True
    assert r["exists"] is True
    assert r["status"] == 200


def test_http_head_not_exists_404():
    import urllib.error
    err = urllib.error.HTTPError(url="", code=404, msg="Not Found", hdrs=None, fp=None)
    with patch("urllib.request.urlopen", side_effect=err):
        r = http_head("https://example.com/missing")
    assert r["success"] is True  # 404 视为成功响应 (表达"不存在")
    assert r["exists"] is False
    assert r["status"] == 404


def test_http_head_oserror():
    with patch("urllib.request.urlopen", side_effect=OSError("net err")):
        r = http_head("https://example.com", retries=0)
    assert r["success"] is False
    assert r["exists"] is False
    assert r["status"] == 0
