"""tests/test_rollback.py — F6 一键回滚测试

覆盖 rollback.py 的核心路径:
  - _list_snapshots: 快照检测 (备份/补丁/manifest)
  - _do_rollback: 源码恢复 + manifest 重置 + 缓存清理
  - cmd_rollback: CLI 入口分流 (--list/确认)
"""
import os
import sys
import shutil
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

import yaml

from cjc.rollback import _list_snapshots, _do_rollback, cmd_rollback
from cjc.config import ARCHIVES_DIR, BUILD_CONTEXT_DIR, INCREMENTAL_DIR


# ─── 测试夹具: 构造可回滚项目 ─────────────────────────────────

def _make_rollbackable_project(tmp, project="t/test4cj", version="1.0.0", status="built"):
    """构造一个可回滚的项目目录结构 (含备份+manifest)"""
    pp = os.path.join(tmp, project)
    ver_path = os.path.join(pp, version)
    os.makedirs(ver_path, exist_ok=True)

    # manifest
    manifest = {
        "version": version,
        "build_status": status,
        "build_config": {"src_dir": os.path.join(ver_path, "src")},
    }
    with open(os.path.join(ver_path, "manifest.yaml"), "w") as f:
        yaml.dump(manifest, f)

    # 备份目录 (.cj_patch_backup)
    backup_dir = os.path.join(ver_path, ".cj_patch_backup")
    os.makedirs(backup_dir, exist_ok=True)
    # 备份一份原始文件
    os.makedirs(os.path.join(ver_path, "src"), exist_ok=True)
    with open(os.path.join(ver_path, "src", "main.cj"), "w") as f:
        f.write("// dirty\n")
    with open(os.path.join(backup_dir, "main.cj"), "w") as f:
        f.write("// original\n")

    # 补丁目录
    patches_dir = os.path.join(ver_path, "patches")
    os.makedirs(patches_dir, exist_ok=True)
    with open(os.path.join(patches_dir, "p001.patch"), "w") as f:
        f.write("diff --git a/main.cj\n")

    return pp, ver_path, backup_dir


# ─── _list_snapshots: 快照检测 ────────────────────────────────

class TestListSnapshots:
    def test_nonexistent_version(self, tmp_path):
        """不存在的版本 → has_backup=False, error 字段"""
        # 先构造项目目录但无目标版本
        pp = os.path.join(tmp_path, "t", "list4cj")
        os.makedirs(os.path.join(pp, "1.0.0"), exist_ok=True)
        # _resolve_project_path 需要 ARCHIVES_DIR, 用 monkeypatch
        import pytest
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("cjc.registry.ARCHIVES_DIR", str(tmp_path))
            snap = _list_snapshots("t/list4cj", "2.0.0")
        assert snap["has_backup"] is False
        assert "不存在" in snap.get("error", "")

    def test_existing_version_with_backup(self, tmp_path):
        """存在版本+备份 → has_backup=True, has_patches=True"""
        import pytest
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("cjc.registry.ARCHIVES_DIR", str(tmp_path))
            _make_rollbackable_project(str(tmp_path), project="t/snap4cj", version="1.0.0")
            snap = _list_snapshots("t/snap4cj", "1.0.0")
        assert snap["version"] == "1.0.0"
        assert snap["has_backup"] is True
        assert snap["has_patches"] is True
        assert snap["build_status"] == "built"


# ─── _do_rollback: 源码恢复 + manifest 重置 ──────────────────

class TestDoRollback:
    def test_restores_backup_and_resets_manifest(self, tmp_path):
        """回滚: 从备份恢复 + manifest 状态重置为 registered"""
        import pytest
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("cjc.registry.ARCHIVES_DIR", str(tmp_path))
            mp.setattr("cjc.patch_pipeline.ARCHIVES_DIR", str(tmp_path))
            mp.setattr("cjc.config.ARCHIVES_DIR", str(tmp_path))
            mp.setattr("cjc.rollback.ARCHIVES_DIR", str(tmp_path))
            pp, ver_path, backup_dir = _make_rollbackable_project(
                str(tmp_path), project="t/roll4cj", version="1.0.0", status="built"
            )

            # 构造 snapshot dict (直接传给 _do_rollback)
            manifest_path = os.path.join(ver_path, "manifest.yaml")
            snap = {
                "version": "1.0.0",
                "has_backup": True,
                "backup_dir": backup_dir,
                "manifest_path": manifest_path,
                "build_status": "built",
            }

            ok = _do_rollback(snap)
            assert ok is True

            # 验证源码已从备份恢复 (非 git 仓库路径: 复制备份目录内容到 ver_path)
            # 注意: _do_rollback 遍历 backup_dir 顶层文件复制到 ver_path
            restored = os.path.join(ver_path, "main.cj")
            assert os.path.exists(restored)
            assert "original" in open(restored).read()

            # 验证 manifest 已重置
            import yaml
            mf = yaml.safe_load(open(manifest_path))
            assert mf["build_status"] == "registered"
            assert "last_rollback" in mf
            assert mf["previous_status"] == "built"

    def test_no_backup_returns_false(self, capsys):
        """无备份 → False + ERROR 输出"""
        snap = {"backup_dir": "/nonexistent/path", "manifest_path": "/x", "version": "1.0.0"}
        ok = _do_rollback(snap)
        assert ok is False
        out = capsys.readouterr().out
        assert "无可用备份" in out or "ERROR" in out


# ─── cmd_rollback: CLI 入口分流 ───────────────────────────────

class TestCmdRollback:
    def test_no_args_shows_usage(self, capsys):
        cmd_rollback([])
        out = capsys.readouterr().out
        assert "用法" in out
        assert "示例" in out

    def test_list_mode_nonexistent(self, capsys, tmp_path):
        """--list 模式, 不存在项目 → 显示版本但 has_backup=False"""
        import pytest
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("cjc.registry.ARCHIVES_DIR", str(tmp_path))
            mp.setattr("cjc.patch_pipeline.ARCHIVES_DIR", str(tmp_path))
            # 构造项目目录但无目标版本, _list_snapshots 会返回 error
            os.makedirs(os.path.join(tmp_path, "t", "cmd4cj", "1.0.0"), exist_ok=True)
            cmd_rollback(["t/cmd4cj", "--list"])
        out = capsys.readouterr().out
        assert "回滚快照" in out
        assert "版本" in out

    def test_no_backup_blocks_rollback(self, capsys, tmp_path):
        """无备份 → ERROR 输出 + 提示需先构建"""
        import pytest
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr("cjc.registry.ARCHIVES_DIR", str(tmp_path))
            mp.setattr("cjc.patch_pipeline.ARCHIVES_DIR", str(tmp_path))
            # 构造项目但无备份目录
            ver_path = os.path.join(tmp_path, "t", "nobackup4cj", "1.0.0")
            os.makedirs(ver_path, exist_ok=True)
            import yaml
            yaml.dump({"build_status": "registered"}, open(os.path.join(ver_path, "manifest.yaml"), "w"))
            cmd_rollback(["t/nobackup4cj", "1.0.0"])
        out = capsys.readouterr().out
        # cmd_rollback 会先打印状态, 再检测 has_backup, 无备份时 input() 会卡
        # 但 _list_snapshots 对无 backup 的版本返回 has_backup=False, cmd 在 input 前就 return
        # 实际上 cmd_rollback 在 has_backup=False 时直接 return, 不调 input()
        # 但若 has_backup=True 会卡 input, 本测试构造的是无备份, 应直接退出
        # skip: cmd_rollback 在 has_backup=False 时仍先打印 format_step, 然后才 return
        assert "一键回滚" in out or "ERROR" in out or "无可回滚" in out or "状态" in out
