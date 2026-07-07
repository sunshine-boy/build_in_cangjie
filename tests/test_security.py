"""tests/test_security.py — cjc.security 安全工具测试

覆盖 security.py 的核心路径:
  - _compute_sha256: SHA256 文件签名 (64KB chunk 版, N1 下沉统一定义)
  - _safe_extractall: 已由 test_safe_extractall.py 覆盖, 此处仅补模块入口可达性

注: _safe_extractall 的恶意 tar 拒绝行为已在 test_safe_extractall.py 详测,
本文件聚焦 _compute_sha256 (N1 统一定义, 三副本消除的署名逻辑)
"""
import os
import sys
import hashlib
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.security import _compute_sha256, _safe_extractall


# ─── _compute_sha256: SHA256 签名 ────────────────────────────────

def test_compute_sha256_empty_file(tmp_path):
    """空文件 SHA256 = e3b0c44... (已知空哈希)"""
    f = tmp_path / "empty"
    f.write_bytes(b"")
    h = _compute_sha256(str(f))
    assert h == hashlib.sha256(b"").hexdigest()
    assert h == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_compute_sha256_small_content(tmp_path):
    f = tmp_path / "small"
    f.write_bytes(b"hello world\n")
    h = _compute_sha256(str(f))
    assert h == hashlib.sha256(b"hello world\n").hexdigest()


def test_compute_sha256_large_chunked(tmp_path):
    """大于 64KB chunk 的文件分块哈希仍正确"""
    f = tmp_path / "big"
    data = b"0" * (65536 * 3 + 100)  # 3+ chunk, 触发循环
    f.write_bytes(data)
    h = _compute_sha256(str(f))
    assert h == hashlib.sha256(data).hexdigest()


def test_compute_sha256_hex_format(tmp_path):
    """返回 64 字符 hex (256 bit = 64 hex)"""
    f = tmp_path / "x"
    f.write_bytes(b"abc")
    h = _compute_sha256(str(f))
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)


def test_compute_sha256_binary_content(tmp_path):
    """二进制内容 (含 0x00) 哈希正确"""
    f = tmp_path / "bin"
    data = bytes(range(256))
    f.write_bytes(data)
    h = _compute_sha256(str(f))
    assert h == hashlib.sha256(data).hexdigest()


def test_compute_sha256_deterministic(tmp_path):
    """同内容两次哈希一致"""
    f = tmp_path / "det"
    f.write_bytes(b"deterministic test" * 100)
    h1 = _compute_sha256(str(f))
    h2 = _compute_sha256(str(f))
    assert h1 == h2


def test_compute_sha256_distinct_for_distinct_content(tmp_path):
    """不同内容哈希不同"""
    f1 = tmp_path / "a"
    f1.write_bytes(b"content A")
    f2 = tmp_path / "b"
    f2.write_bytes(b"content B")
    assert _compute_sha256(str(f1)) != _compute_sha256(str(f2))


# ─── _safe_extractall: 模块入口可达性 (详测见 test_safe_extractall.py) ─

def test_safe_extractall_importable():
    """security._safe_extractall 可从模块直接 import (N1 下沉后入口)"""
    assert callable(_safe_extractall)
