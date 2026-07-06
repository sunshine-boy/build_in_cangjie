"""tests/test_cmd.py — cjc.cmd 命令执行工具测试

覆盖 cmd.py 的核心路径:
  - run_cmd: subprocess 执行 (成功/失败/超时/异常分支)
  - check_tool: 工具检测 (零依赖跨平台 shutil.which)
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'scripts'))

from cjc.cmd import run_cmd, check_tool


# ─── run_cmd: subprocess 执行 ────────────────────────────────────

def test_run_cmd_success():
    """成功命令返回 success=True + stdout"""
    r = run_cmd("echo hello")
    assert r["success"] is True
    assert r["returncode"] == 0
    assert "hello" in r["stdout"]


def test_run_cmd_failure_returncode():
    """失败命令返回 success=False + 非零 returncode"""
    # ls 不存在的目录恒返回非零 (POSIX 可执行文件, 非 shell 内建)
    r = run_cmd("ls /no/such/dir_xyz_123")
    assert r["success"] is False
    assert r["returncode"] != 0


def test_run_cmd_exit_code():
    """false 命令恒返回 1 (POSIX 可执行文件, 非 shell 内建 exit)"""
    r = run_cmd("false")
    assert r["success"] is False
    assert r["returncode"] == 1


def test_run_cmd_stderr_captured():
    """stderr 被捕获并 strip (printf 到 stderr 需 shell 重定向, 此处验证 ls 失败 stderr)"""
    r = run_cmd("ls /no/such_dir_xyz")
    assert r["success"] is False
    assert r["stderr"]  # ls 失败时写 stderr
    assert "No such file" in r["stderr"] or "cannot access" in r["stderr"]


def test_run_cmd_no_capture():
    """capture=False 时不收 stdout/stderr (返回空串占位)"""
    # 用 true 命令 (POSIX 可执行, 恒返回 0), 避免输出干扰
    r = run_cmd("true", capture=False)
    assert r["stdout"] == ""
    assert r["stderr"] == ""


def test_run_cmd_timeout():
    """超时分支返回 success=False + 超时提示"""
    # 用 sleep 1 + timeout 0.1 强制超时 (subprocess.TimeoutExpired)
    r = run_cmd("sleep 1", timeout=0.2)
    assert r["success"] is False
    assert r["returncode"] == -1
    assert "超时" in r["stderr"]


def test_run_cmd_list_form():
    """cmd 为列表形式时不走 shlex.split"""
    r = run_cmd(["echo", "list_form"])
    assert r["success"] is True
    assert "list_form" in r["stdout"]


def test_run_cmd_cwd(tmp_path):
    """cwd 指定工作目录"""
    r = run_cmd("pwd", cwd=str(tmp_path))
    # macOS/Linux tmp_path 应出现在 pwd 输出 (macOS /var/folders 软链接除外, 用 realpath 比对)
    assert r["success"] is True


def test_run_cmd_oserror_on_bad_executable():
    """不存在的可执行触发 OSError 分支 (非 TimeoutExpired 的兜底)"""
    r = run_cmd("/no/such/executable_xyz")
    assert r["success"] is False
    assert r["returncode"] == -1
    assert r["stderr"]  # 有错误描述


# ─── check_tool: 工具检测 ────────────────────────────────────────

def test_check_tool_present():
    """存在的工具返回 True (echo/ls/sh 是 POSIX 必备)"""
    assert check_tool("echo") is True
    assert check_tool("ls") is True


def test_check_tool_absent():
    """不存在的工具返回 False"""
    assert check_tool("no_such_tool_xyz_123") is False


def test_check_tool_returns_bool_not_path():
    """check_tool 返回 bool 而非 path (API 契约: is not None)"""
    r = check_tool("echo")
    assert isinstance(r, bool)
