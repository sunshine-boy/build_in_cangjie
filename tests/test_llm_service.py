"""tests/test_llm_service.py — cjc.llm_service LLM 服务测试

覆盖 llm_service.py 的核心路径:
  - call_llm: 禁用时返回 None / 非 HTTPS 拒绝 / API 错误 / 请求失败
  - 安全守卫: HTTPS 强制 + _LLM_INSECURE 豁免

注: 不打真实 LLM API, 全部 mock urllib.request.urlopen
模块级常量按 envvar 计算, 用 importlib.reload 按用例 env 重算
"""
import os
import sys
import json
import importlib
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


def _reload_llm(monkeypatch, api_key="test-key", endpoint="https://api.example.com/v1",
                insecure=None):
    """按用例 env reload llm_service, 强制重算模块级常量

    importlib.reload 比 del sys.modules + re-import 更可靠:
    旧模块的 sys.modules 引用被原位替换, 不受其他模块持有旧引用影响
    """
    monkeypatch.setenv("CJC_LLM_API_KEY", api_key)
    monkeypatch.setenv("CJC_LLM_ENDPOINT", endpoint)
    if insecure is None:
        monkeypatch.delenv("CJC_LLM_INSECURE", raising=False)
    else:
        monkeypatch.setenv("CJC_LLM_INSECURE", insecure)
    from cjc import llm_service
    return importlib.reload(llm_service)


# ─── call_llm: 禁用分支 ──────────────────────────────────────────

def test_call_llm_disabled_returns_none(monkeypatch):
    llm = _reload_llm(monkeypatch, api_key="", endpoint="https://api.example.com/v1")
    assert llm.LLM_ENABLED is False
    assert llm.call_llm("any prompt") is None


# ─── call_llm: HTTPS 安全守卫 ────────────────────────────────────

def test_call_llm_rejects_non_https(monkeypatch):
    """非 HTTPS 端点拒绝 (默认 _LLM_INSECURE=0)"""
    llm = _reload_llm(monkeypatch, endpoint="http://insecure.example.com/v1")
    r = llm.call_llm("test")
    assert r is not None
    assert "[安全拒绝]" in r
    assert "HTTPS" in r


def test_call_llm_insecure_bypass_warns(monkeypatch, capsys):
    """_LLM_INSECURE=1 跳过 HTTPS 检查但发警告"""
    llm = _reload_llm(monkeypatch, endpoint="http://insecure.example.com/v1",
                     insecure="1")

    with patch("urllib.request.urlopen") as mock_open:
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(
            {"choices": [{"message": {"content": "mock reply"}}]}
        ).encode("utf-8")
        mock_open.return_value.__enter__.return_value = mock_resp
        mock_open.return_value.__exit__.return_value = None
        r = llm.call_llm("test")
        out = capsys.readouterr().out
        assert "非 HTTPS" in out or "中间人" in out


def test_call_llm_https_accepted(monkeypatch):
    """HTTPS 端点不被拒绝 (走到 urlopen mock)"""
    llm = _reload_llm(monkeypatch, endpoint="https://secure.example.com/v1")

    with patch("urllib.request.urlopen") as mock_open:
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(
            {"choices": [{"message": {"content": "ok reply"}}]}
        ).encode("utf-8")
        mock_open.return_value.__enter__.return_value = mock_resp
        mock_open.return_value.__exit__.return_value = None
        r = llm.call_llm("test")
        assert r == "ok reply"


# ─── call_llm: API 错误分支 ──────────────────────────────────────

def test_call_llm_http_error(monkeypatch):
    llm = _reload_llm(monkeypatch)

    import urllib.error
    err = urllib.error.HTTPError(url="", code=429, msg="rate limited",
                                 hdrs=None, fp=None)
    err.read = lambda: b'{"error":"rate limit"}'

    with patch("urllib.request.urlopen", side_effect=err):
        r = llm.call_llm("test")
        assert r is not None
        assert "[API 错误 429]" in r
        assert "rate limit" in r


# ─── call_llm: 请求失败分支 ──────────────────────────────────────

def test_call_llm_oserror(monkeypatch):
    llm = _reload_llm(monkeypatch)

    with patch("urllib.request.urlopen", side_effect=OSError("connection refused")):
        r = llm.call_llm("test")
        assert r is not None
        assert "[请求失败]" in r
        assert "connection refused" in r


def test_call_llm_value_error(monkeypatch):
    llm = _reload_llm(monkeypatch)

    # urlopen 返回非 JSON 触发 json.loads ValueError
    with patch("urllib.request.urlopen") as mock_open:
        mock_resp = MagicMock()
        mock_resp.read.return_value = b"not json"
        mock_open.return_value.__enter__.return_value = mock_resp
        mock_open.return_value.__exit__.return_value = None
        r = llm.call_llm("test")
        assert r is not None
        assert "[请求失败]" in r


# ─── call_llm: prompt 截断 ───────────────────────────────────────

def test_call_llm_truncates_long_prompt(monkeypatch):
    """prompt 超 5000 字符被截断"""
    llm = _reload_llm(monkeypatch)

    captured_payload = {}
    def fake_urlopen(req, timeout=None):
        captured_payload["data"] = json.loads(req.data.decode("utf-8"))
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(
            {"choices": [{"message": {"content": "ok"}}]}
        ).encode("utf-8")
        ctx = MagicMock()
        ctx.__enter__.return_value = mock_resp
        ctx.__exit__.return_value = None
        return ctx

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        llm.call_llm("x" * 10000)
        assert "data" in captured_payload
        assert len(captured_payload["data"]["messages"][1]["content"]) <= 5000


# ─── call_llm: system_prompt 注入 ───────────────────────────────

def test_call_llm_system_prompt_override(monkeypatch):
    llm = _reload_llm(monkeypatch)

    captured = {}
    def fake_urlopen(req, timeout=None):
        captured["data"] = json.loads(req.data.decode("utf-8"))
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(
            {"choices": [{"message": {"content": "ok"}}]}
        ).encode("utf-8")
        ctx = MagicMock()
        ctx.__enter__.return_value = mock_resp
        ctx.__exit__.return_value = None
        return ctx

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        llm.call_llm("user", system_prompt="custom system")
        assert "data" in captured
        assert captured["data"]["messages"][0]["content"] == "custom system"
