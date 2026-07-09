"""tests/test_cache.py — 构建缓存测试

覆盖:
  - step_incremental_hash: 步骤级增量哈希
  - check_step_incremental: 检查可跳过
  - save_step_incremental: 保存步骤哈希
  - compute_src_hash: 源码哈希
"""
import os
import sys
import hashlib
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestStepIncrementalHash:
    """step_incremental_hash 步骤级增量哈希"""

    def test_returns_tuple(self, tmp_path):
        from cjc import cache as mod
        orig = mod.INCREMENTAL_DIR
        try:
            mod.INCREMENTAL_DIR = str(tmp_path / "inc")
            h, path = mod.step_incremental_hash("Step4", None, "t/p", "1.0.0")
            assert isinstance(h, str)
            assert len(h) == 64  # SHA256 hex
            assert path.endswith("Step4.hash")
        finally:
            mod.INCREMENTAL_DIR = orig

    def test_different_step_different_hash(self, tmp_path):
        from cjc import cache as mod
        orig = mod.INCREMENTAL_DIR
        try:
            mod.INCREMENTAL_DIR = str(tmp_path / "inc")
            h1, _ = mod.step_incremental_hash("Step4", None, "t/p", "1.0.0")
            h2, _ = mod.step_incremental_hash("Step5", None, "t/p", "1.0.0")
            assert h1 != h2
        finally:
            mod.INCREMENTAL_DIR = orig

    def test_src_dir_affects_hash(self, tmp_path):
        from cjc import cache as mod
        orig = mod.INCREMENTAL_DIR
        try:
            mod.INCREMENTAL_DIR = str(tmp_path / "inc")
            src = tmp_path / "src"
            src.mkdir()
            (src / "main.cj").write_text("func main() {}")

            h1, _ = mod.step_incremental_hash("Step4", str(src), "t/p", "1.0.0")
            # 修改源码
            (src / "main.cj").write_text("func main() { println(\"hi\") }")
            h2, _ = mod.step_incremental_hash("Step4", str(src), "t/p", "1.0.0")
            assert h1 != h2
        finally:
            mod.INCREMENTAL_DIR = orig


class TestCheckAndSaveStepIncremental:
    """check_step_incremental + save_step_incremental"""

    def test_check_before_save_returns_false(self, tmp_path):
        from cjc import cache as mod
        orig = mod.INCREMENTAL_DIR
        try:
            mod.INCREMENTAL_DIR = str(tmp_path / "inc")
            assert not mod.check_step_incremental("Step4", None, "t/p", "1.0.0")
        finally:
            mod.INCREMENTAL_DIR = orig

    def test_save_then_check_returns_true(self, tmp_path):
        from cjc import cache as mod
        orig = mod.INCREMENTAL_DIR
        try:
            mod.INCREMENTAL_DIR = str(tmp_path / "inc")
            mod.save_step_incremental("Step4", None, "t/p", "1.0.0")
            assert mod.check_step_incremental("Step4", None, "t/p", "1.0.0")
        finally:
            mod.INCREMENTAL_DIR = orig

    def test_src_change_invalidates_cache(self, tmp_path):
        from cjc import cache as mod
        orig = mod.INCREMENTAL_DIR
        try:
            mod.INCREMENTAL_DIR = str(tmp_path / "inc")
            src = tmp_path / "src"
            src.mkdir()
            (src / "main.cj").write_text("func main() {}")
            mod.save_step_incremental("Step4", str(src), "t/p", "1.0.0")
            (src / "main.cj").write_text("func main() { println() }")
            assert not mod.check_step_incremental("Step4", str(src), "t/p", "1.0.0")
        finally:
            mod.INCREMENTAL_DIR = orig


class TestComputeSrcHash:
    """compute_src_hash 源码哈希"""

    def test_nonexistent_dir_returns_none(self):
        from cjc.cache import compute_src_hash
        assert compute_src_hash("/nonexistent") is None

    def test_empty_dir_returns_hash(self, tmp_path):
        from cjc.cache import compute_src_hash
        src = tmp_path / "src"
        src.mkdir()
        h = compute_src_hash(str(src))
        assert h is not None
        assert len(h) == 64

    def test_changing_file_changes_hash(self, tmp_path):
        from cjc.cache import compute_src_hash
        src = tmp_path / "src"
        src.mkdir()
        (src / "main.cj").write_text("func a() {}")
        h1 = compute_src_hash(str(src))
        (src / "main.cj").write_text("func b() {}")
        h2 = compute_src_hash(str(src))
        assert h1 != h2
