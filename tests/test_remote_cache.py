"""tests/test_remote_cache.py — 远程构建缓存 (P3-4 拆分模块)

覆盖 remote_cache.py 的纯函数:
  - _remote_cache_key: 缓存键生成
  - push_remote_cache: 上传 (本地文件模式)
  - pull_remote_cache: 下载 (本地文件模式)
  - check_remote_cache: 存在性检查
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.remote_cache import (
    _remote_cache_key,
    push_remote_cache,
    pull_remote_cache,
    check_remote_cache,
)


class TestRemoteCacheKey:
    """_remote_cache_key 缓存键生成"""

    def test_basic_format(self):
        """基本格式"""
        key = _remote_cache_key("hello4cj", "1.0.0", "abc123def456")
        assert "hello4cj" in key
        assert "1.0.0" in key
        assert "abc123def456" in key
        assert key.endswith(".cache.gz")

    def test_with_namespace(self):
        """带命名空间的项目, / 在 project_id 中被替换为 -"""
        key = _remote_cache_key("example/myapp", "1.0.0", "testhash")
        assert key.startswith("example-myapp")  # / 替换为 -
        assert "example/myapp" not in key       # 原始 / 已替换
        assert "testhash" in key

    def test_short_hash(self):
        """使用 hash 前 16 字符"""
        key = _remote_cache_key("proj", "1.0", "a" * 64)
        assert ("a" * 16) in key
        assert ("a" * 17) not in key  # 只取 16 位


class TestPushRemoteCache:
    """push_remote_cache 上传 (本地文件模式)"""

    def test_disabled_by_default(self):
        """默认未启用时返回 False"""
        from cjc import remote_cache
        remote_cache.REMOTE_CACHE_ENABLED = False
        result = push_remote_cache("test", "1.0", "hash", "/tmp")
        assert result is False

    def test_local_file_mode(self, tmp_path):
        """本地文件模式: 上传成功"""
        from cjc import remote_cache
        # 配置本地文件模式
        remote_cache.REMOTE_CACHE_URL = str(tmp_path)
        remote_cache.REMOTE_CACHE_ENABLED = True

        # 创建模拟构建产物
        artifacts = os.path.join(tmp_path, "packaging")
        os.makedirs(artifacts)
        with open(os.path.join(artifacts, "output.tar.gz"), "w") as f:
            f.write("test artifact content")

        result = push_remote_cache("test-proj", "1.0.0", "testhash123", artifacts)
        assert result is True, f"push 失败: {result}"

        # 验证文件已创建
        key = _remote_cache_key("test-proj", "1.0.0", "testhash123")
        cache_path = os.path.join(str(tmp_path), key)
        assert os.path.exists(cache_path), f"缓存文件不存在: {cache_path}"

    def test_nonexistent_artifacts(self, tmp_path):
        """构建产物目录不存在时返回 False"""
        from cjc import remote_cache
        remote_cache.REMOTE_CACHE_URL = str(tmp_path)
        remote_cache.REMOTE_CACHE_ENABLED = True

        result = push_remote_cache("test", "1.0", "hash", "/nonexistent/path")
        assert result is False


class TestCheckRemoteCache:
    """check_remote_cache 存在性检查"""

    def test_disabled_by_default(self):
        """未启用时返回 False"""
        from cjc import remote_cache
        remote_cache.REMOTE_CACHE_ENABLED = False
        assert check_remote_cache("test", "1.0", "hash") is False

    def test_exists_after_push(self, tmp_path):
        """push 后检查应存在"""
        from cjc import remote_cache
        remote_cache.REMOTE_CACHE_URL = str(tmp_path)
        remote_cache.REMOTE_CACHE_ENABLED = True

        artifacts = os.path.join(tmp_path, "packaging")
        os.makedirs(artifacts)
        with open(os.path.join(artifacts, "output.tar.gz"), "w") as f:
            f.write("data")

        push_remote_cache("ck-proj", "1.0", "existshash", artifacts)
        assert check_remote_cache("ck-proj", "1.0", "existshash") is True

    def test_not_exists(self, tmp_path):
        """不存在的缓存返回 False"""
        from cjc import remote_cache
        remote_cache.REMOTE_CACHE_URL = str(tmp_path)
        remote_cache.REMOTE_CACHE_ENABLED = True

        assert check_remote_cache("no-such", "1.0", "nonesist") is False


class TestPullRemoteCache:
    """pull_remote_cache 下载"""

    def test_disabled_by_default(self):
        """未启用时返回 False"""
        from cjc import remote_cache
        remote_cache.REMOTE_CACHE_ENABLED = False
        assert pull_remote_cache("test", "1.0", "hash", "/tmp") is False

    def test_pull_after_push(self, tmp_path):
        """push 后 pull 应成功"""
        from cjc import remote_cache
        remote_cache.REMOTE_CACHE_URL = str(tmp_path)
        remote_cache.REMOTE_CACHE_ENABLED = True

        # push
        artifacts = os.path.join(tmp_path, "packaging")
        os.makedirs(artifacts)
        with open(os.path.join(artifacts, "hello.tar.gz"), "w") as f:
            f.write("build output data")

        push_remote_cache("pull-test", "1.0", "pullhash", artifacts)

        # pull
        output = os.path.join(tmp_path, "downloaded")
        result = pull_remote_cache("pull-test", "1.0", "pullhash", output)
        assert result is True, "pull 失败"
        assert os.path.isdir(output), f"输出目录不存在: {output}"
        # 应有解压的内容
        contents = os.listdir(output)
        assert len(contents) > 0

    def test_miss(self, tmp_path):
        """未上传的缓存返回 False"""
        from cjc import remote_cache
        remote_cache.REMOTE_CACHE_URL = str(tmp_path)
        remote_cache.REMOTE_CACHE_ENABLED = True

        assert pull_remote_cache("miss", "1.0", "nohash", str(tmp_path)) is False
