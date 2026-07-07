"""tests/test_safe_extractall.py — P0-1 路径穿越防护测试

验证 _safe_extractall 拒绝恶意 tar 包成员:
  - 绝对路径成员
  - 含 .. 的穿越成员
  - 指向外部的软链接
正常成员应能正常解压。
"""
import io
import os
import sys
import tarfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.security import _safe_extractall


def _make_tar(members):
    """构造内存 tar 包. members: list[(name, content_bytes_or_None, linkname_or_None)]"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content, linkname in members:
            if content is None and linkname is not None:
                # 软链接
                info = tarfile.TarInfo(name=name)
                info.type = tarfile.SYMTYPE
                info.linkname = linkname
                tar.addfile(info)
            else:
                data = content or b""
                info = tarfile.TarInfo(name=name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TestSafeExtractall:
    """P0-1: tarfile 路径穿越防护"""

    def test_normal_files_extract_ok(self, tmp_path):
        """正常文件可解压"""
        payload = _make_tar([
            ("foo.txt", b"hello", None),
            ("bar/baz.txt", b"world", None),
        ])
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            _safe_extractall(tar, str(tmp_path))
        assert (tmp_path / "foo.txt").read_text() == "hello"
        assert (tmp_path / "bar" / "baz.txt").read_text() == "world"

    def test_absolute_path_normalized(self, tmp_path):
        """绝对路径成员被规范化到 dest 内 (data filter 行为)

        Python 3.12+ 的 data filter 会剥离前导 /, 把 /etc/evil.txt → etc/evil.txt,
        落点必在 dest 内, 不会真的写到 /etc。这是官方推荐的安全行为。
        3.9-3.11 走手动校验会抛 ValueError 拒绝 (无 filter='data' 参数)。
        """
        payload = _make_tar([
            ("/etc/evil.txt", b"normalized", None),
        ])
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            try:
                _safe_extractall(tar, str(tmp_path))
                # data filter 路径: 规范化到 dest/etc/evil.txt
                assert (tmp_path / "etc" / "evil.txt").read_text() == "normalized"
                # 确保未写到真实 /etc
                assert not os.path.exists("/etc/evil.txt")
            except ValueError:
                # 旧 Python 手动校验路径: 拒绝绝对路径
                pass

    def test_dotdot_traversal_rejected(self, tmp_path):
        """含 .. 的穿越成员被拒绝"""
        payload = _make_tar([
            ("../escape.txt", b"pwned", None),
        ])
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            with pytest.raises(Exception):
                _safe_extractall(tar, str(tmp_path))

    def test_nested_dotdot_rejected(self, tmp_path):
        """深层 .. 穿越被拒绝"""
        payload = _make_tar([
            ("legit/../../escape.txt", b"pwned", None),
        ])
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            with pytest.raises(Exception):
                _safe_extractall(tar, str(tmp_path))

    def test_symlink_external_rejected(self, tmp_path):
        """指向外部的软链接被拒绝 (仅旧 Python 走手动校验路径时触发)"""
        payload = _make_tar([
            ("link", None, "../../etc/passwd"),
        ])
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
            # data filter (3.12+ 可用, 3.9-3.11 走手动校验路径) 会拒绝, 或手动校验拒绝
            # 3.9-3.11 tarfile 无 LinkOutsideDestinationError/AbsolutePathError (3.12+ 专属),
            # 用 getattr 兜底拿不到的退化为 Exception (手动校验路径抛 ValueError)
            _312_errors = tuple(
                e for e in (
                    getattr(tarfile, "LinkOutsideDestinationError", None),
                    getattr(tarfile, "AbsolutePathError", None),
                ) if e is not None
            )
            with pytest.raises((ValueError,) + _312_errors + (Exception,)):
                _safe_extractall(tar, str(tmp_path))
