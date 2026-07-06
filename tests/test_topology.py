"""tests/test_topology.py — cjc.topology 依赖拓扑排序测试

覆盖 topology.py 的核心路径:
  - parse_dependencies: cjpm.toml 解析 (标准/测试/FFI 依赖 + 无文件)
  - topology_sort: Kahn 算法拓扑排序 + 循环检测
  - print_dep_tree: ASCII 依赖树打印
  - cmd_topology: CLI 入口
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.topology import parse_dependencies, topology_sort, print_dep_tree, cmd_topology


# ─── parse_dependencies: cjpm.toml 解析 ────────────────────────────

def test_parse_dependencies_missing_file():
    assert parse_dependencies("/no/such.toml") == {}


def test_parse_dependencies_standard(tmp_path):
    p = tmp_path / "cjpm.toml"
    p.write_text(
        "dependencies:\n"
        "  libfoo:\n"
        "    path: ../libfoo\n"
        "  libbar:\n"
        "    git: https://example.com/libbar.git\n"
        "    tag: v1.0\n"
    )
    deps = parse_dependencies(str(p))
    assert "libfoo" in deps
    assert deps["libfoo"]["path"] == "../libfoo"
    assert "libbar" in deps
    assert deps["libbar"]["git"].endswith("libbar.git")
    assert deps["libbar"]["tag"] == "v1.0"


def test_parse_dependencies_test_deps(tmp_path):
    p = tmp_path / "cjpm.toml"
    p.write_text(
        "test-dependencies:\n"
        "  testlib:\n"
        "    path: ../testlib\n"
    )
    deps = parse_dependencies(str(p))
    assert "testlib" in deps
    assert deps["testlib"].get("test_only") is True


def test_parse_dependencies_ffi(tmp_path):
    p = tmp_path / "cjpm.toml"
    p.write_text(
        "ffi:\n"
        "  c:\n"
        "    libc:\n"
        "      path: ../libc\n"
    )
    deps = parse_dependencies(str(p))
    assert "ffi:libc" in deps
    assert deps["ffi:libc"].get("ffi") is True


def test_parse_dependencies_empty(tmp_path):
    """无 dependencies 键的 YAML → 返回 {}"""
    p = tmp_path / "cjpm.toml"
    # 用 YAML map 格式 (非 TOML 静态赋值), load_yaml 解析为 dict
    p.write_text("name: x\n")
    assert parse_dependencies(str(p)) == {}


# ─── topology_sort: Kahn 算法 ──────────────────────────────────────

def test_topology_sort_missing_cjpm():
    r = topology_sort("/no/such/dir")
    assert r["phases"] == []
    assert "error" in r


def test_topology_sort_no_deps(tmp_path):
    (tmp_path / "cjpm.toml").write_text("name: x\n")
    r = topology_sort(str(tmp_path))
    assert r["has_cycle"] is False
    assert r["phases"] == [["self"]]


def test_topology_sort_with_deps(tmp_path):
    (tmp_path / "cjpm.toml").write_text(
        "dependencies:\n"
        "  libfoo:\n"
        "    path: ../libfoo\n"
        "  libbar:\n"
        "    path: ../libbar\n"
    )
    r = topology_sort(str(tmp_path))
    assert r["has_cycle"] is False
    assert len(r["phases"]) == 2  # Phase 0: self, Phase 1: deps
    assert r["phases"][0] == ["self"]
    assert set(r["phases"][1]) == {"libfoo", "libbar"}
    assert r["total_nodes"] == 3  # self + libfoo + libbar


def test_topology_sort_ffI_deps_counted(tmp_path):
    (tmp_path / "cjpm.toml").write_text(
        "ffi:\n"
        "  c:\n"
        "    libc:\n"
        "      path: ../libc\n"
    )
    r = topology_sort(str(tmp_path))
    assert r["total_nodes"] == 2  # self + ffi:libc


# ─── print_dep_tree: ASCII 打印 ────────────────────────────────────

def test_print_dep_tree_basic(tmp_path, capsys):
    deps = {
        "libfoo": {"name": "libfoo", "path": "../libfoo"},
        "libbar": {"name": "libbar", "git": "url", "tag": "v1"},
    }
    print_dep_tree(deps)
    out = capsys.readouterr().out
    assert "libfoo" in out
    assert "libbar" in out
    assert "../libfoo" in out
    assert "url@v1" in out


def test_print_dep_tree_test_only(tmp_path, capsys):
    print_dep_tree({"tlib": {"name": "tlib", "test_only": True}})
    out = capsys.readouterr().out
    assert "[test]" in out


def test_print_dep_tree_ffi(tmp_path, capsys):
    print_dep_tree({"ffi:x": {"name": "x", "ffi": True}})
    out = capsys.readouterr().out
    assert "[FFI]" in out


def test_print_dep_tree_indent(tmp_path, capsys):
    print_dep_tree({"lib": {"name": "lib", "path": "p"}}, indent=2)
    out = capsys.readouterr().out
    # indent=2 → 4 空格前缀
    assert "    ├──" in out


# ─── cmd_topology: CLI 入口 ────────────────────────────────────────

def test_cmd_topology_no_dir_exits():
    import pytest
    with pytest.raises(SystemExit):
        cmd_topology(["/no/such/dir_xyz"])


def test_cmd_topology_missing_cjpm_warns(tmp_path, capsys):
    """目录存在但无 cjpm.toml → topology_sort 返 error, 输出警告"""
    cmd_topology([str(tmp_path)])
    out = capsys.readouterr().out
    assert "未找到 cjpm.toml" in out


def test_cmd_topology_with_deps(tmp_path, capsys):
    (tmp_path / "cjpm.toml").write_text(
        "name: myproj\nversion: '1.0'\n"
        "dependencies:\n"
        "  libfoo:\n"
        "    path: ../libfoo\n"
    )
    cmd_topology([str(tmp_path)])
    out = capsys.readouterr().out
    assert "myproj" in out
    assert "无循环依赖" in out
    assert "Phase" in out
    assert "libfoo" in out
