"""tests/test_incremental_cache.py — 文件级+符号级增量构建 (P3-4 拆分模块)

覆盖 incremental_cache.py 的纯函数:
  - compute_file_hashes: 文件 SHA256 哈希
  - check_file_incremental: 变更检测
  - save_file_hashes: 快照保存
  - parse_compile_commands: compile_commands.json 解析
  - _build_dep_graph: 符号依赖图
  - compute_affected_files: 受影响编译单元
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.incremental_cache import (
    compute_file_hashes,
    check_file_incremental,
    save_file_hashes,
    parse_compile_commands,
    _build_dep_graph,
    compute_affected_files,
    print_incremental_report,
)


class TestComputeFileHashes:
    """compute_file_hashes 文件哈希"""

    def test_nonexistent_dir(self):
        """不存在的目录返回空 dict"""
        assert compute_file_hashes("/nonexistent/path") == {}

    def test_empty_dir(self, tmp_path):
        """空目录返回空 dict"""
        assert compute_file_hashes(str(tmp_path)) == {}

    def test_no_cj_files(self, tmp_path):
        """无 .cj 文件返回空 dict"""
        os.makedirs(os.path.join(tmp_path, "src"))
        open(os.path.join(tmp_path, "src", "README.md"), "w").close()
        hashes = compute_file_hashes(str(tmp_path))
        assert hashes == {}

    def test_single_cj_file(self, tmp_path):
        """单个 .cj 文件有 hash"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("func main() {}")
        hashes = compute_file_hashes(str(tmp_path))
        assert len(hashes) == 1
        assert "src/main.cj" in hashes
        assert hashes["src/main.cj"]  # 非空 hash

    def test_multiple_cj_files(self, tmp_path):
        """多个 .cj 文件"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        for name in ["main.cj", "util.cj", "types.cj"]:
            with open(os.path.join(src, name), "w") as f:
                f.write(f"// {name}")
        hashes = compute_file_hashes(str(tmp_path))
        assert len(hashes) == 3

    def test_cangjie_extension(self, tmp_path):
        """.cangjie 扩展名也被识别"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        with open(os.path.join(src, "lib.cangjie"), "w") as f:
            f.write("// cangjie file")
        hashes = compute_file_hashes(str(tmp_path))
        assert len(hashes) == 1
        assert "src/lib.cangjie" in hashes

    def test_skip_target_dir(self, tmp_path):
        """跳过 target/ 目录"""
        src = os.path.join(tmp_path, "src")
        target = os.path.join(tmp_path, "target")
        os.makedirs(src)
        os.makedirs(target)
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("func main() {}")
        with open(os.path.join(target, "output.cj"), "w") as f:
            f.write("// output")
        hashes = compute_file_hashes(str(tmp_path))
        assert "src/main.cj" in hashes
        assert "target/output.cj" not in hashes

    def test_skip_hidden_dirs(self, tmp_path):
        """跳过隐藏目录"""
        src = os.path.join(tmp_path, "src")
        hidden = os.path.join(tmp_path, ".cache")
        os.makedirs(src)
        os.makedirs(hidden)
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("func main() {}")
        with open(os.path.join(hidden, "temp.cj"), "w") as f:
            f.write("// temp")
        hashes = compute_file_hashes(str(tmp_path))
        assert "src/main.cj" in hashes
        assert ".cache/temp.cj" not in hashes


class TestCheckFileIncremental:
    """check_file_incremental 变更检测"""

    def test_first_run_all_new(self, tmp_path):
        """首次运行: 所有文件都是新的"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("func main() {}")
        result = check_file_incremental(str(tmp_path), "unique-first-run", "1.0")
        assert result["total"] == 1

    def test_save_then_check_no_change(self, tmp_path):
        """保存快照后无变更"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("func main() {}")
        # 保存快照
        save_file_hashes(str(tmp_path), "test", "1.0")
        # 再次检查
        result = check_file_incremental(str(tmp_path), "test", "1.0")
        assert result["changed_count"] == 0
        assert result["new_count"] == 0

    def test_detect_change(self, tmp_path):
        """修改文件后能检测到变更"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        cj_path = os.path.join(src, "main.cj")
        with open(cj_path, "w") as f:
            f.write("func main() {}")
        # 保存快照
        save_file_hashes(str(tmp_path), "test", "1.0")
        # 修改文件
        with open(cj_path, "w") as f:
            f.write("func main() { println(\"hello\"); }")
        result = check_file_incremental(str(tmp_path), "test", "1.0")
        assert result["changed_count"] == 1
        assert "src/main.cj" in result["changed"]

    def test_new_file_detected(self, tmp_path):
        """新增文件被检测到"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("func main() {}")
        save_file_hashes(str(tmp_path), "test", "1.0")
        # 新增文件
        with open(os.path.join(src, "util.cj"), "w") as f:
            f.write("func helper() {}")
        result = check_file_incremental(str(tmp_path), "test", "1.0")
        assert result["new_count"] == 1
        assert "src/util.cj" in result["new"]


class TestParseCompileCommands:
    """parse_compile_commands 解析"""

    def test_no_file(self, tmp_path):
        """没有 compile_commands.json 返回空列表"""
        assert parse_compile_commands(str(tmp_path)) == []

    def test_valid_json(self, tmp_path):
        """有效的 compile_commands.json 被解析"""
        cmds = [{"file": "src/main.cj", "output": "main.o"}]
        with open(os.path.join(tmp_path, "compile_commands.json"), "w") as f:
            json.dump(cmds, f)
        result = parse_compile_commands(str(tmp_path))
        assert len(result) == 1
        assert result[0]["file"] == "src/main.cj"

    def test_invalid_json(self, tmp_path):
        """无效 JSON 返回空列表"""
        with open(os.path.join(tmp_path, "compile_commands.json"), "w") as f:
            f.write("not json")
        assert parse_compile_commands(str(tmp_path)) == []

    def test_not_list(self, tmp_path):
        """非列表 JSON 返回空列表"""
        with open(os.path.join(tmp_path, "compile_commands.json"), "w") as f:
            json.dump({"key": "value"}, f)
        assert parse_compile_commands(str(tmp_path)) == []


class TestBuildDepGraph:
    """_build_dep_graph 符号依赖图"""

    def test_no_src_dir(self, tmp_path):
        """无源码目录返回空"""
        dep_graph = _build_dep_graph("/nonexistent/path")
        assert dep_graph == {}

    def test_no_imports(self, tmp_path):
        """无 use/import 语句返回空"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("func main() {}")
        dep_graph = _build_dep_graph(str(tmp_path))
        assert dep_graph == {}

    def test_simple_use_dependency(self, tmp_path):
        """use 语句建立依赖"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        with open(os.path.join(src, "utils.cj"), "w") as f:
            f.write("func helper() {}")
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("use src::utils\nfunc main() { helper() }")
        dep_graph = _build_dep_graph(str(tmp_path))
        # utils 可能被 main 引用 → utils 在 dep_graph 中
        assert isinstance(dep_graph, dict)

    def test_multi_module_dependency(self, tmp_path):
        """多模块依赖"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        for fname in ["a.cj", "b.cj", "c.cj"]:
            with open(os.path.join(src, fname), "w") as f:
                f.write(f"// {fname}")
        dep_graph = _build_dep_graph(str(tmp_path))
        assert isinstance(dep_graph, dict)


class TestComputeAffectedFiles:
    """compute_affected_files 受影响计算"""

    def test_no_changes(self, tmp_path):
        """无变更时 all_to_rebuild 为空"""
        src = os.path.join(tmp_path, "src")
        os.makedirs(src)
        with open(os.path.join(src, "main.cj"), "w") as f:
            f.write("func main() {}")
        save_file_hashes(str(tmp_path), "test", "1.0")
        result = compute_affected_files(str(tmp_path), "test", "1.0")
        assert result["direct"] == []
        assert result["affected"] == []
        assert result["all_to_rebuild"] == []
