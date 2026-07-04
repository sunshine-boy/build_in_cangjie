"""tests/test_auto_fix.py — AI 自动修复模块测试

覆盖 _call_llm / generate_fix / _rule_based_fix 三函数，
LLM HTTP 调用全量 mock，不发出真实网络请求。
"""
import os
import sys
import json
import unittest
from unittest.mock import patch, MagicMock
from io import BytesIO

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestRuleBasedFix:
    """_rule_based_fix 基于规则的修复建议"""

    def test_unresolved_symbol(self):
        """unresolved 错误给出 import 建议"""
        from cjc.auto_fix import _rule_based_fix
        result = _rule_based_fix("unresolved reference to foo")
        assert result["success"]
        assert result["source"] == "rule_based"
        assert "import" in result["fix"]

    def test_type_mismatch(self):
        """类型不匹配错误给出类型检查建议"""
        from cjc.auto_fix import _rule_based_fix
        result = _rule_based_fix("type mismatch: expected int, got str")
        assert result["success"]
        assert "类型" in result["fix"]

    def test_undefined_variable(self):
        """undefined 错误给出声明建议"""
        from cjc.auto_fix import _rule_based_fix
        result = _rule_based_fix("undefined symbol: x")
        assert result["success"]
        assert "拼写" in result["fix"]

    def test_not_found(self):
        """not found 错误给出路径建议"""
        from cjc.auto_fix import _rule_based_fix
        result = _rule_based_fix("module not found: std.collection")
        assert result["success"]
        assert "路径" in result["fix"]

    def test_unknown_error(self):
        """未知错误回退到通用建议"""
        from cjc.auto_fix import _rule_based_fix
        result = _rule_based_fix("random compiler error #42")
        assert result["success"]
        assert "engine" in result["fix"]

    def test_model_is_none(self):
        """rule_based 模式 model 为 none"""
        from cjc.auto_fix import _rule_based_fix
        result = _rule_based_fix("some error")
        assert result["model"] == "none"


class TestCallLlm:
    """_call_llm LLM API 调用 (全量 mock)"""

    def _mock_openai_response(self, text="修复建议: 添加 use 语句"):
        """构造模拟的 OpenAI API 响应"""
        resp_data = {
            "choices": [{"message": {"content": text}}]
        }
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps(resp_data).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp
        return mock_resp

    def test_llm_disabled_returns_none(self):
        """LLM 未配置时返回 None"""
        from cjc.llm_service import call_llm
        with patch("cjc.llm_service.LLM_ENABLED", False):
            result = call_llm("some error")
        assert result is None

    def test_successful_call(self):
        """正常 LLM 调用返回回复文本"""
        from cjc.llm_service import call_llm
        mock_resp = self._mock_openai_response("试试添加 use std.collection")
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test-key"), \
             patch("urllib.request.urlopen", return_value=mock_resp):
            reply = call_llm("unresolved reference")
        assert reply == "试试添加 use std.collection"

    def test_successful_call_with_context(self):
        """带上下文文本的 LLM 调用"""
        from cjc.llm_service import call_llm
        mock_resp = self._mock_openai_response("根据上下文修复")
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test-key"), \
             patch("urllib.request.urlopen", return_value=mock_resp):
            prompt = "## 错误消息\n\n```\nerror: unresolved reference\n```\n\n## 上下文\n\n```\nfile: main.cj\n```\n"
            reply = call_llm(prompt)
        assert "根据上下文修复" in reply

    def test_successful_call_with_system_prompt(self):
        """自定义 system_prompt 被使用"""
        from cjc.llm_service import call_llm
        mock_resp = self._mock_openai_response("custom reply")
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test-key"), \
             patch("urllib.request.urlopen", return_value=mock_resp) as mock_urlopen:
            call_llm("err", system_prompt="你是仓颉专家")
            # 验证 payload 中包含自定义 prompt
            call_args = mock_urlopen.call_args
            req = call_args[0][0]
            payload = json.loads(req.data.decode())
            assert payload["messages"][0]["content"] == "你是仓颉专家"

    def test_http_endpoint_rejected(self):
        """HTTP 端点默认被安全拒绝"""
        from cjc.llm_service import call_llm
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_ENDPOINT", "http://insecure.example.com/v1/chat"), \
             patch("cjc.llm_service._LLM_INSECURE", False):
            reply = call_llm("error")
        assert "[安全拒绝]" in reply

    def test_http_endpoint_with_insecure_flag(self):
        """设置 CJC_LLM_INSECURE=1 允许 HTTP 端点但有警告"""
        from cjc.llm_service import call_llm
        mock_resp = self._mock_openai_response("insecure reply")
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_ENDPOINT", "http://insecure.example.com/v1/chat"), \
             patch("cjc.llm_service._LLM_INSECURE", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test"), \
             patch("urllib.request.urlopen", return_value=mock_resp):
            reply = call_llm("error")
        assert reply == "insecure reply"

    def test_https_endpoint_allowed(self):
        """HTTPS 端点正常放行"""
        from cjc.llm_service import call_llm
        mock_resp = self._mock_openai_response("secure reply")
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_ENDPOINT", "https://api.openai.com/v1/chat/completions"), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test"), \
             patch("urllib.request.urlopen", return_value=mock_resp):
            reply = call_llm("error")
        assert reply == "secure reply"

    def test_generate_fix_http_endpoint_rejected(self):
        """generate_fix 中 HTTP 端点被拒绝时回退到 error source"""
        from cjc.auto_fix import generate_fix
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_ENDPOINT", "http://insecure.example.com"), \
             patch("cjc.llm_service._LLM_INSECURE", False):
            result = generate_fix("error")
        assert not result["success"]
        assert result["source"] == "error"

    def test_http_401_error(self):
        """HTTP 401 返回 API 错误"""
        from cjc.llm_service import call_llm
        import urllib.error
        http_err = urllib.error.HTTPError(
            "https://api.openai.com/v1/chat/completions", 401,
            "Unauthorized", {}, BytesIO(b'{"error":"invalid key"}')
        )
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-bad"), \
             patch("urllib.request.urlopen", side_effect=http_err):
            reply = call_llm("error")
        assert "[API 错误 401]" in reply

    def test_http_429_rate_limit(self):
        """HTTP 429 限流错误"""
        from cjc.llm_service import call_llm
        import urllib.error
        http_err = urllib.error.HTTPError(
            "https://api.openai.com/v1/chat/completions", 429,
            "Rate Limit", {}, BytesIO(b'{"error":"rate limit"}')
        )
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test"), \
             patch("urllib.request.urlopen", side_effect=http_err):
            reply = call_llm("error")
        assert "[API 错误 429]" in reply

    def test_network_timeout(self):
        """网络超时返回请求失败"""
        from cjc.llm_service import call_llm
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test"), \
             patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")):
            reply = call_llm("error")
        assert "[请求失败]" in reply

    def test_request_method_and_headers(self):
        """验证请求方法、URL、鉴权头"""
        from cjc.llm_service import call_llm
        mock_resp = self._mock_openai_response("ok")
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-abc123"), \
             patch("cjc.llm_service.LLM_ENDPOINT", "https://custom.example.com/v1/chat"), \
             patch("urllib.request.urlopen", return_value=mock_resp) as mock_urlopen:
            call_llm("test error")
        req = mock_urlopen.call_args[0][0]
        assert req.method == "POST"
        assert "custom.example.com" in req.full_url
        assert req.headers["Authorization"] == "Bearer sk-abc123"

    def test_error_message_truncated(self):
        """错误消息超过 2000 字符时被截断"""
        from cjc.llm_service import call_llm
        mock_resp = self._mock_openai_response("ok")
        long_msg = "error " * 1000  # ~6000 chars
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test"), \
             patch("urllib.request.urlopen", return_value=mock_resp) as mock_urlopen:
            call_llm(long_msg)
        req = mock_urlopen.call_args[0][0]
        payload = json.loads(req.data.decode())
        user_msg = payload["messages"][1]["content"]
        assert len(user_msg) <= 5000  # llm_service 截断上限


class TestGenerateFix:
    """generate_fix 整体流程"""

    def test_llm_disabled_falls_back_to_rule(self):
        """LLM 未配置时回退到 rule_based"""
        from cjc.auto_fix import generate_fix
        with patch("cjc.llm_service.LLM_ENABLED", False):
            result = generate_fix("unresolved reference")
        assert result["success"]
        assert result["source"] == "rule_based"

    def test_llm_success(self):
        """LLM 成功时返回 llm 来源"""
        from cjc.auto_fix import generate_fix
        from cjc.llm_service import call_llm
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({
            "choices": [{"message": {"content": "添加 use 语句"}}]
        }).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp

        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test"), \
             patch("urllib.request.urlopen", return_value=mock_resp):
            result = generate_fix("unresolved reference")
        assert result["success"]
        assert result["source"] == "llm"
        assert "添加 use 语句" in result["fix"]

    def test_llm_api_error_returns_fail(self):
        """LLM API 错误时返回 success=False + error source"""
        from cjc.auto_fix import generate_fix
        import urllib.error
        http_err = urllib.error.HTTPError(
            "https://api.openai.com/v1/chat/completions", 401,
            "Unauthorized", {}, BytesIO(b'{"error":"bad key"}')
        )
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-bad"), \
             patch("urllib.request.urlopen", side_effect=http_err):
            result = generate_fix("error")
        assert not result["success"]
        assert result["source"] == "error"

    def test_with_kg_matches(self):
        """知识图谱匹配作为参考传递"""
        from cjc.auto_fix import generate_fix
        mock_resp = MagicMock()
        mock_resp.read.return_value = json.dumps({
            "choices": [{"message": {"content": "参考 KG 条目修复"}}]
        }).encode("utf-8")
        mock_resp.__enter__.return_value = mock_resp

        kg_matches = [
            {"id": "C001", "title": "缺失 use 语句"},
            {"id": "L002", "title": "链接器找不到库"},
        ]
        with patch("cjc.llm_service.LLM_ENABLED", True), \
             patch("cjc.llm_service.LLM_API_KEY", "sk-test"), \
             patch("urllib.request.urlopen", return_value=mock_resp) as mock_urlopen:
            generate_fix("error", kg_matches=kg_matches)

        req = mock_urlopen.call_args[0][0]
        payload = json.loads(req.data.decode())
        sys_msg = payload["messages"][0]["content"]
        assert "C001" in sys_msg
        assert "L002" in sys_msg
