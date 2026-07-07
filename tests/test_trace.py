"""tests/test_trace.py — cjc.trace 构建溯源测试

覆盖 trace.py 的核心路径:
  - _scan_archives: 扫描 archives/ 收集产物信息
  - trace_artifact: 按文件名/SHA256 追溯
  - cmd_trace: CLI 入口分流 (list/--sha256/无参)
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.trace import _scan_archives, trace_artifact, cmd_trace


# ─── 测试夹具: 构造可溯源产物 ─────────────────────────────────────

def _make_traceable_archive(tmp, project="t/proj4cj", version="1.0.0",
                            artifact_name="proj-1.0.0.tar.gz", sha256="abc123"):
    """在 archives/ 下构造一个含产物 + sha256 文件的项目"""
    ver_path = os.path.join(tmp, "archives", project, version)
    pkg_dir = os.path.join(ver_path, "packaging")
    os.makedirs(pkg_dir, exist_ok=True)

    # 产物文件
    artifact_path = os.path.join(pkg_dir, artifact_name)
    with open(artifact_path, "w") as f:
        f.write("fake tar content")

    # SHA256 文件
    with open(artifact_path + ".sha256", "w") as f:
        f.write(f"{sha256}  {artifact_name}\n")

    # manifest.yaml
    import yaml
    manifest = {
        "version": version,
        "build_status": "built",
        "build_config": {"package": {"platform": "linux", "arch": "x86_64"}},
        "cangjie_version": "0.1.5",
        "finished_at": "2026-07-01T00:00:00Z",
    }
    with open(os.path.join(ver_path, "manifest.yaml"), "w") as f:
        yaml.dump(manifest, f, allow_unicode=True)

    return artifact_path, sha256


# ─── _scan_archives ───────────────────────────────────────────────

def test_scan_archives_empty(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    assert _scan_archives() == []


def test_scan_archives_missing_dir(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "no_such"))
    assert _scan_archives() == []


def test_scan_archives_finds_artifact(monkeypatch, tmp_path):
    art, sha = _make_traceable_archive(str(tmp_path))
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    arts = _scan_archives()
    assert len(arts) == 1
    a = arts[0]
    assert a["artifact"] == "proj-1.0.0.tar.gz"
    assert a["sha256"] == sha
    assert a["project"] == "t/proj4cj"
    assert a["version"] == "1.0.0"
    assert a["platform"] == "linux"


def test_scan_archives_skips_sha_sbom_files(monkeypatch, tmp_path):
    """packaging 目录下的 .sha256/.sbom.json 不算独立产物"""
    art, sha = _make_traceable_archive(str(tmp_path))
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    arts = _scan_archives()
    names = [a["artifact"] for a in arts]
    assert "proj-1.0.0.tar.gz" in names
    assert not any(n.endswith(".sha256") for n in names)
    assert not any(n.endswith(".sbom.json") for n in names)


# ─── trace_artifact: 按文件名/SHA256 追溯 ─────────────────────────

def test_trace_artifact_by_name(monkeypatch, tmp_path):
    _make_traceable_archive(str(tmp_path))
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    m = trace_artifact("proj-1.0.0.tar.gz")
    assert len(m) == 1
    assert m[0]["artifact"] == "proj-1.0.0.tar.gz"


def test_trace_artifact_case_insensitive(monkeypatch, tmp_path):
    _make_traceable_archive(str(tmp_path))
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    m = trace_artifact("PROJ-1.0.0.TAR.GZ")
    assert len(m) == 1


def test_trace_artifact_by_sha256(monkeypatch, tmp_path):
    _, sha = _make_traceable_archive(str(tmp_path), sha256="deadbeef1234")
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    m = trace_artifact("deadbeef", use_sha256=True)
    assert len(m) == 1
    assert m[0]["sha256"] == "deadbeef1234"


def test_trace_artifact_no_match(monkeypatch, tmp_path):
    _make_traceable_archive(str(tmp_path))
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    assert trace_artifact("no_such_artifact_xyz") == []


def test_trace_artifact_empty_archives(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    assert trace_artifact("anything") == []


# ─── cmd_trace: CLI 入口分流 ─────────────────────────────────────

def test_cmd_trace_no_args_exits(monkeypatch, tmp_path):
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    import pytest
    with pytest.raises(SystemExit):
        cmd_trace([])


def test_cmd_trace_list(monkeypatch, tmp_path, capsys):
    _make_traceable_archive(str(tmp_path))
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    cmd_trace(["list"])
    out = capsys.readouterr().out
    assert "proj-1.0.0.tar.gz" in out or "产物" in out


def test_cmd_trace_by_name(monkeypatch, tmp_path, capsys):
    _make_traceable_archive(str(tmp_path))
    monkeypatch.setattr("cjc.trace.ARCHIVES_DIR", str(tmp_path / "archives"))
    monkeypatch.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path / "archives"))
    cmd_trace(["proj-1.0.0.tar.gz"])
    out = capsys.readouterr().out
    assert "溯源" in out or "proj" in out
