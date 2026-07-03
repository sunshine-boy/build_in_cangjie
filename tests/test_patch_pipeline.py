"""tests/test_patch_pipeline.py — 补丁管线测试

覆盖 patch_pipeline.py 的纯函数与文件系统操作:
  - _get_patches_dir / _get_backup_dir: 路径拼接
  - _compute_sha256: SHA256 计算
  - _load_patch_index: 索引加载
  - _next_patch_number: 补丁号生成
"""
import os
import sys
import hashlib
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestGetPatchesDir:
    """_get_patches_dir 补丁目录路径"""

    def test_path_format(self, tmp_path):
        """路径格式正确"""
        from cjc.patch_pipeline import _get_patches_dir, PATCHES_DIRNAME
        patches_dir = _get_patches_dir(str(tmp_path), "1.0")
        assert patches_dir == os.path.join(str(tmp_path), "1.0", PATCHES_DIRNAME)

    def test_creates_dir(self, tmp_path):
        """目录不存在时自动创建"""
        from cjc.patch_pipeline import _get_patches_dir
        patches_dir = _get_patches_dir(str(tmp_path), "2.0")
        assert os.path.isdir(patches_dir)


class TestGetBackupDir:
    """_get_backup_dir 备份目录路径"""

    def test_path_format(self, tmp_path):
        """路径格式正确"""
        from cjc.patch_pipeline import _get_backup_dir, BACKUP_DIRNAME
        backup_dir = _get_backup_dir(str(tmp_path), "1.0")
        assert backup_dir == os.path.join(str(tmp_path), "1.0", BACKUP_DIRNAME)

    def test_does_not_create_dir(self, tmp_path):
        """不自动创建目录 (与 _get_patches_dir 不同)"""
        from cjc.patch_pipeline import _get_backup_dir
        backup_dir = _get_backup_dir(str(tmp_path), "1.0")
        assert not os.path.exists(backup_dir)


class TestComputeSha256:
    """_compute_sha256 哈希计算"""

    def test_known_content(self, tmp_path):
        """已知内容的 SHA256"""
        from cjc.patch_pipeline import _compute_sha256
        content = b"hello world"
        f = tmp_path / "test.txt"
        f.write_bytes(content)
        expected = hashlib.sha256(content).hexdigest()
        assert _compute_sha256(str(f)) == expected

    def test_empty_file(self, tmp_path):
        """空文件的 SHA256"""
        from cjc.patch_pipeline import _compute_sha256
        f = tmp_path / "empty.txt"
        f.write_bytes(b"")
        expected = hashlib.sha256(b"").hexdigest()
        assert _compute_sha256(str(f)) == expected

    def test_large_file(self, tmp_path):
        """大文件分块读取正确"""
        from cjc.patch_pipeline import _compute_sha256
        content = b"x" * 100000  # 100KB, 超过 65536 chunk size
        f = tmp_path / "large.txt"
        f.write_bytes(content)
        expected = hashlib.sha256(content).hexdigest()
        assert _compute_sha256(str(f)) == expected

    def test_binary_content(self, tmp_path):
        """二进制内容正确"""
        from cjc.patch_pipeline import _compute_sha256
        content = bytes(range(256))
        f = tmp_path / "binary.txt"
        f.write_bytes(content)
        expected = hashlib.sha256(content).hexdigest()
        assert _compute_sha256(str(f)) == expected


class TestLoadPatchIndex:
    """_load_patch_index 索引加载"""

    def test_nonexistent_returns_default(self, tmp_path):
        """不存在的索引返回默认结构"""
        from cjc.patch_pipeline import _load_patch_index
        index = _load_patch_index(str(tmp_path))
        assert "patches" in index
        assert index["patches"] == []
        assert "created_at" in index
        assert "updated_at" in index

    def test_load_existing(self, tmp_path):
        """加载已有索引"""
        from cjc.patch_pipeline import _load_patch_index, PATCH_INDEX_FILE
        import yaml
        index_data = {"patches": [{"number": 1, "desc": "fix"}], "created_at": "2026-07-03", "updated_at": "2026-07-03"}
        with open(os.path.join(str(tmp_path), PATCH_INDEX_FILE), "w") as f:
            yaml.dump(index_data, f)
        index = _load_patch_index(str(tmp_path))
        assert len(index["patches"]) == 1
        assert index["patches"][0]["number"] == 1


class TestNextPatchNumber:
    """_next_patch_number 补丁号生成"""

    def test_empty_dir_returns_1(self, tmp_path):
        """空目录返回 1"""
        from cjc.patch_pipeline import _next_patch_number
        assert _next_patch_number(str(tmp_path)) == 1

    def test_with_existing_patches(self, tmp_path):
        """有补丁时返回最大号 +1"""
        from cjc.patch_pipeline import _next_patch_number
        (tmp_path / "001-fix.patch").write_text("patch1")
        (tmp_path / "002-feature.patch").write_text("patch2")
        assert _next_patch_number(str(tmp_path)) == 3

    def test_non_numeric_ignored(self, tmp_path):
        """非数字开头的补丁被忽略"""
        from cjc.patch_pipeline import _next_patch_number
        (tmp_path / "readme.patch").write_text("not a patch")
        (tmp_path / "005-real.patch").write_text("real patch")
        assert _next_patch_number(str(tmp_path)) == 6

    def test_non_patch_files_ignored(self, tmp_path):
        """非 .patch 文件被忽略"""
        from cjc.patch_pipeline import _next_patch_number
        (tmp_path / "001.txt").write_text("text")
        (tmp_path / "002.md").write_text("markdown")
        assert _next_patch_number(str(tmp_path)) == 1
