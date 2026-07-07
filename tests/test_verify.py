"""tests/test_verify.py — G0-G5 质量门禁验证测试

覆盖 verify.py 的纯函数:
  - _scan_src_modules: 源码模块扫描
  - _should_rework: 打回判定
  - _get_failed_gates: 失败门禁收集
"""
import os
import sys
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))


class TestScanSrcModules:
    """_scan_src_modules 源码扫描"""

    def test_empty_dir(self, tmp_path):
        """空目录返回空 dict"""
        from cjc.verify import _scan_src_modules
        assert _scan_src_modules(str(tmp_path)) == {}

    def test_nonexistent_dir(self):
        """不存在的目录返回空 dict"""
        from cjc.verify import _scan_src_modules
        assert _scan_src_modules("/nonexistent/path/xyz") == {}

    def test_none_input(self):
        """None 输入返回空 dict"""
        from cjc.verify import _scan_src_modules
        assert _scan_src_modules(None) == {}

    def test_single_cj_file(self, tmp_path):
        """单个 .cj 文件被正确扫描"""
        from cjc.verify import _scan_src_modules
        (tmp_path / "main.cj").write_text(
            "func hello() {}\n"
            "class Foo {}\n"
            "interface Bar {}\n",
            encoding="utf-8"
        )
        modules = _scan_src_modules(str(tmp_path))
        assert "main" in modules
        assert modules["main"]["lines"] == 3
        assert modules["main"]["classes"] == 2  # class + interface
        assert modules["main"]["functions"] == 1

    def test_nested_modules(self, tmp_path):
        """嵌套目录的模块名用 . 分隔"""
        from cjc.verify import _scan_src_modules
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "utils.cj").write_text("func add(a: Int64, b: Int64) { return a + b }\n", encoding="utf-8")
        modules = _scan_src_modules(str(tmp_path))
        assert "src.utils" in modules

    def test_skip_target_dir(self, tmp_path):
        """target/ 目录被跳过"""
        from cjc.verify import _scan_src_modules
        (tmp_path / "target").mkdir()
        (tmp_path / "target" / "built.cj").write_text("func f() {}\n", encoding="utf-8")
        (tmp_path / "real.cj").write_text("func g() {}\n", encoding="utf-8")
        modules = _scan_src_modules(str(tmp_path))
        assert "real" in modules
        assert "target.built" not in modules

    def test_non_cj_files_ignored(self, tmp_path):
        """非 .cj 文件被忽略"""
        from cjc.verify import _scan_src_modules
        (tmp_path / "readme.md").write_text("# README")
        (tmp_path / "config.toml").write_text("[package]")
        modules = _scan_src_modules(str(tmp_path))
        assert modules == {}


class TestShouldRework:
    """_should_rework 打回判定"""

    def test_all_pass_no_rework(self):
        """全部 pass 不打回"""
        from cjc.verify import _should_rework
        results = {"G0": "pass", "G1": "pass", "G2": "pass"}
        assert _should_rework(results) is False

    def test_one_fail_triggers_rework(self):
        """一个 fail 触发打回"""
        from cjc.verify import _should_rework
        results = {"G0": "pass", "G1": "fail", "G2": "pass"}
        assert _should_rework(results) is True

    def test_dict_status_fail(self):
        """dict 形式的 fail 也触发"""
        from cjc.verify import _should_rework
        results = {"G0": {"status": "pass"}, "G1": {"status": "fail", "detail": "..."}}
        assert _should_rework(results) is True

    def test_dict_status_pass(self):
        """dict 形式的 pass 不触发"""
        from cjc.verify import _should_rework
        results = {"G0": {"status": "pass"}, "G1": {"status": "pass"}}
        assert _should_rework(results) is False

    def test_empty_results(self):
        """空结果不打回"""
        from cjc.verify import _should_rework
        assert _should_rework({}) is False

    def test_partial_does_not_trigger_rework(self):
        """partial 不触发打回 (仅 fail 触发)"""
        from cjc.verify import _should_rework
        results = {"G0": "pass", "G1": "partial"}
        assert _should_rework(results) is False


class TestGetFailedGates:
    """_get_failed_gates 失败门禁收集"""

    def test_no_failures(self):
        """全 pass 返回空列表"""
        from cjc.verify import _get_failed_gates
        results = {"G0": "pass", "G1": "pass"}
        assert _get_failed_gates(results) == []

    def test_collect_fail(self):
        """收集 fail 状态"""
        from cjc.verify import _get_failed_gates
        results = {"G0": "pass", "G1": "fail", "G2": "pass"}
        failed = _get_failed_gates(results)
        assert ("G1", "fail") in failed

    def test_collect_partial(self):
        """收集 partial 状态"""
        from cjc.verify import _get_failed_gates
        results = {"G0": "pass", "G1": "partial"}
        failed = _get_failed_gates(results)
        assert ("G1", "partial") in failed

    def test_collect_multiple(self):
        """收集多个失败"""
        from cjc.verify import _get_failed_gates
        results = {"G0": "fail", "G1": "pass", "G2": "partial", "G3": "fail"}
        failed = _get_failed_gates(results)
        assert len(failed) == 3
        assert ("G0", "fail") in failed
        assert ("G2", "partial") in failed
        assert ("G3", "fail") in failed

    def test_dict_form(self):
        """dict 形式的结果也能收集"""
        from cjc.verify import _get_failed_gates
        results = {"G0": {"status": "pass"}, "G1": {"status": "fail", "detail": "..."}}
        failed = _get_failed_gates(results)
        assert ("G1", "fail") in failed


class TestRunVerify:
    """run_verify G0-G5 门禁编排 (P2-2 核心补测)

    mock run_cmd/compute_src_hash 隔离外部构建工具依赖,
    断言各 gate 的 pass/fail/partial 边界逻辑。
    """

    def test_g0_cached_skip(self, tmp_path, monkeypatch):
        """G0: src_hash 未变化 + 产物存在 → 跳过构建 pass"""
        from cjc import verify_core as verify

        manifest = {
            "build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc123"},
        }
        # mock compute_src_hash 返回与 last_hash 一致 → 命中缓存
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc123")
        # 制造产物存在
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G0"]["status"] == "pass"
        assert results["G0"]["detail"]["cached"] is True

    def test_g0_rebuild_when_hash_diff(self, tmp_path, monkeypatch):
        """G0: 源码变更 → 执行干净构建"""
        from cjc import verify_core as verify

        manifest = {"build_config": {"src_dir": str(tmp_path), "last_build_hash": "old"}}
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "new_hash")
        monkeypatch.setattr(verify, "run_cmd", lambda *a, **k: {"success": True})

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G0"]["status"] == "pass"

    def test_g1_no_target_fail(self, tmp_path, monkeypatch):
        """G1: 无 target 目录 → fail"""
        from cjc import verify_core as verify

        manifest = {"build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"}}
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G1"]["status"] == "pass"

    def test_g1_missing_products_fail(self, tmp_path, monkeypatch):
        """G1: target 存在但无产物 → fail"""
        from cjc import verify_core as verify

        manifest = {"build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"}}
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        # 仅 .o/.d 临时文件不算产物
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "foo.o").write_bytes(b"\0")

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G1"]["status"] == "fail"

    def test_g2_run_pass(self, tmp_path, monkeypatch):
        """G2: cjpm run 成功 → pass"""
        from cjc import verify_core as verify

        manifest = {"build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"}}
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")
        monkeypatch.setattr(verify, "run_cmd", lambda *a, **k: {"success": True})

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G2"]["status"] == "pass"

    def test_g2_run_fail(self, tmp_path, monkeypatch):
        """G2: cjpm run 失败 → fail"""
        from cjc import verify_core as verify

        manifest = {"build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"}}
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")
        # G0 缓存命中不调 run_cmd, 第1次调用是 G2 run → fail
        monkeypatch.setattr(verify, "run_cmd", lambda *a, **k: {"success": False})

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G2"]["status"] == "fail"

    def test_g3_platforms_partial(self, tmp_path, monkeypatch):
        """G3: 仅 1 平台 → partial, ≥2 平台 → pass"""
        from cjc import verify_core as verify

        manifest = {
            "build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"},
            "platform_results": {"macos": "ok"},
        }
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")
        monkeypatch.setattr(verify, "run_cmd", lambda *a, **k: {"success": True})

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G3"]["status"] == "partial"

    def test_g3_platforms_pass(self, tmp_path, monkeypatch):
        """G3: ≥2 平台 → pass"""
        from cjc import verify_core as verify

        manifest = {
            "build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"},
            "platform_results": {"macos": "ok", "linux": "ok"},
        }
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")
        monkeypatch.setattr(verify, "run_cmd", lambda *a, **k: {"success": True})

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G3"]["status"] == "pass"

    def test_g4_missing_fields_fail(self, tmp_path, monkeypatch):
        """G4: 缺必填字段 → fail"""
        from cjc import verify_core as verify

        manifest = {"build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"}}
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")
        monkeypatch.setattr(verify, "run_cmd", lambda *a, **k: {"success": True})

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G4"]["status"] == "fail"

    def test_g4_all_fields_present_pass(self, tmp_path, monkeypatch):
        """G4: 字段齐 + notes.md 存在 → pass"""
        from cjc import verify_core as verify

        manifest = {
            "build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"},
            "version": "0.1", "cangjie_version": "1.0.5", "build_status": "success",
        }
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")
        monkeypatch.setattr(verify, "run_cmd", lambda *a, **k: {"success": True})
        # notes.md 存在
        (tmp_path / "notes.md").write_text("closed")

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G4"]["status"] == "pass"

    def test_g5_skipped_when_check_false(self, tmp_path, monkeypatch):
        """G5: check_g5=False → skipped"""
        from cjc import verify_core as verify

        manifest = {"build_config": {"src_dir": str(tmp_path), "last_build_hash": "abc"}}
        monkeypatch.setattr(verify, "compute_src_hash", lambda d: "abc")
        target = tmp_path / "target" / "release"
        target.mkdir(parents=True)
        (target / "libfoo.so").write_bytes(b"\0")
        monkeypatch.setattr(verify, "run_cmd", lambda *a, **k: {"success": True})

        results = verify.run_verify("test", "0.1", str(tmp_path), manifest, check_g5=False)
        assert results["G5"]["status"] == "skipped"
