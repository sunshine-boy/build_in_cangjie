"""tests/test_dispatch_executor.py — cjc.dispatch_executor 调度执行器测试

覆盖 dispatch_executor.py 的核心路径:
  - _build_single: 单项目构建执行 (未注册/构建成功/SystemExit失败/Exception失败)
  - _verify_single: 质量门禁验证 (manifest缺失/全pass/有fail)
  - _verify_and_retry: 打回重做循环 (首次pass/重试pass/超限rejected)
"""
import os
import sys
import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.dispatch_executor import _build_single, _verify_single, _verify_and_retry
import cjc.dispatch_executor


def _make_project(tmp_path, project_id="t/proj", version="1.0.0", src_dir=None):
    """构造一个已注册项目含 manifest.yaml"""
    safe = project_id.replace("/", "-")
    ver_path = tmp_path / "archives" / safe / version
    ver_path.mkdir(parents=True)
    manifest = {"build_config": {"src_dir": src_dir or str(ver_path)}, "version": version}
    (ver_path / "manifest.yaml").write_text(yaml.dump(manifest))
    return ver_path


# ─── _build_single ────────────────────────────────────────────────

def test_build_single_not_registered(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / pid.replace("/", "-")))
    results = {}
    _build_single("t/no_such", "1.0.0", results)
    assert results["t/no_such"]["status"] == "error"
    assert "未注册" in results["t/no_such"]["error"]


def test_build_single_success(monkeypatch, tmp_path):
    ver_path = _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    monkeypatch.setattr("cjc.driver._execute_step", lambda k, ctx: None)
    monkeypatch.setattr(cjc.dispatch_executor, "BUILD_STEPS", {"Step1": "注册", "Step2": "构建"})
    results = {}
    _build_single("t/proj", "1.0.0", results)
    assert results["t/proj"]["status"] == "success"


def test_build_single_systemexit_failure(monkeypatch, tmp_path):
    ver_path = _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    def fail_step(k, ctx):
        if k == "Step2":
            raise SystemExit("build failed")
    monkeypatch.setattr("cjc.driver._execute_step", fail_step)
    monkeypatch.setattr(cjc.dispatch_executor, "BUILD_STEPS", {"Step1": "注册", "Step2": "构建"})
    results = {}
    _build_single("t/proj", "1.0.0", results)
    assert results["t/proj"]["status"] == "failed"
    assert "Step2" in results["t/proj"]["failed_at"]
    assert "--resume-from=Step2" in results["t/proj"]["resume_cmd"]


def test_build_single_exception_failure(monkeypatch, tmp_path):
    ver_path = _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    def fail_step(k, ctx):
        if k == "Step2":
            raise RuntimeError("unknown boom")
    monkeypatch.setattr("cjc.driver._execute_step", fail_step)
    monkeypatch.setattr(cjc.dispatch_executor, "BUILD_STEPS", {"Step1": "注册", "Step2": "构建"})
    results = {}
    _build_single("t/proj", "1.0.0", results)
    assert results["t/proj"]["status"] == "failed"
    assert "unknown boom" in results["t/proj"]["error"]


# ─── _verify_single ───────────────────────────────────────────────

def test_verify_single_missing_manifest(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / pid.replace("/", "-")))
    r = _verify_single("t/no_such", "1.0.0")
    assert r["passed"] is False
    assert "manifest missing" in r["error"]


def test_verify_single_all_pass(monkeypatch, tmp_path):
    _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    monkeypatch.setattr("cjc.verify.run_verify",
                        lambda *a, **kw: {"G0": "pass", "G5": "pass"})
    r = _verify_single("t/proj", "1.0.0")
    assert r["passed"] is True
    assert r["failed_gates"] == []
    assert r["pass_count"] == 2


def test_verify_single_has_fail(monkeypatch, tmp_path):
    _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    monkeypatch.setattr("cjc.verify.run_verify",
                        lambda *a, **kw: {"G0": "pass", "G5": "fail"})
    r = _verify_single("t/proj", "1.0.0")
    assert r["passed"] is False
    assert "G5" in r["failed_gates"]
    assert r["pass_count"] == 1


# ─── _verify_and_retry ────────────────────────────────────────────

def test_verify_and_retry_first_pass(monkeypatch, tmp_path):
    _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    monkeypatch.setattr("cjc.driver._execute_step", lambda k, ctx: None)
    monkeypatch.setattr(cjc.dispatch_executor, "BUILD_STEPS", {"Step1": "注册"})
    monkeypatch.setattr("cjc.verify.run_verify",
                        lambda *a, **kw: {"G0": "pass"})
    r = _verify_and_retry("t/proj", "1.0.0", max_retries=1)
    assert r["status"] == "verified"
    assert r["retries"] == 0


def test_verify_and_retry_rejected_after_max(monkeypatch, tmp_path):
    _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    monkeypatch.setattr("cjc.driver._execute_step", lambda k, ctx: None)
    monkeypatch.setattr(cjc.dispatch_executor, "BUILD_STEPS", {"Step1": "注册"})
    monkeypatch.setattr("cjc.verify.run_verify",
                        lambda *a, **kw: {"G0": "fail"})
    r = _verify_and_retry("t/proj", "1.0.0", max_retries=1)
    assert r["status"] == "rejected"
    assert "G0" in r["last_failed_gates"]


def test_verify_and_retry_pass_on_retry(monkeypatch, tmp_path, capsys):
    _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    monkeypatch.setattr("cjc.driver._execute_step", lambda k, ctx: None)
    monkeypatch.setattr(cjc.dispatch_executor, "BUILD_STEPS", {"Step1": "注册"})
    # 首次 fail, 重试后 pass
    call_count = {"n": 0}
    def fake_verify(*a, **kw):
        call_count["n"] += 1
        return {"G0": "fail"} if call_count["n"] == 1 else {"G0": "pass"}
    monkeypatch.setattr("cjc.verify.run_verify", fake_verify)
    r = _verify_and_retry("t/proj", "1.0.0", max_retries=2)
    assert r["status"] == "verified"
    assert r["retries"] == 1
    out = capsys.readouterr().out
    assert "打回重做" in out


def test_verify_and_retry_build_fails_continues_to_rejected(monkeypatch, tmp_path):
    """构建失败后仍走验证→门禁全fail→重试→最终rejected

    真实行为: _build_single 把 SystemExit 转成 "failed" 状态, 但 _verify_and_retry
    不就此中止, 继续调 verify (无产物→门禁全fail) → 进重试循环 → 超限 rejected。
    本用例守此行为 (非 bug, 验证-重试循环不区分构建失败vs门禁失败)。
    """
    _make_project(tmp_path)
    monkeypatch.setattr("cjc.registry._resolve_project_path",
                        lambda pid: str(tmp_path / "archives" / pid.replace("/", "-")))
    # mock _build_single 直接返回 failed, 避免耗时构建
    monkeypatch.setattr(cjc.dispatch_executor, "_build_single",
                        lambda pid, ver, status: {"status": "failed", "error": "build failed"})
    monkeypatch.setattr(cjc.dispatch_executor, "BUILD_STEPS", {"Step1": "注册"})
    r = _verify_and_retry("t/proj", "1.0.0", max_retries=3)
    assert r["status"] == "rejected"  # 构建失败→门禁全fail→重试→超限rejected
    assert r["retries"] == 3
