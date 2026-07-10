"""
cjc/cj_pkgs_cli.py — cj-pkgs 预编译包 CLI (v1)
=================================================
提供 push/pull/exists/install/list 命令，
实现 `cj-pkgs://` 协议，供 remote_cache.py 和用户直接使用。

用法:
  cjc-run.py cj-pkgs push   <url>          从 stdin 读取数据并推送到 cj-pkgs
  cjc-run.py cj-pkgs pull   <url>          从 cj-pkgs 拉取数据到 stdout
  cjc-run.py cj-pkgs exists <url>          检查 cj-pkgs 中是否存在
  cjc-run.py cj-pkgs install <pkg> [version]  安装预编译包 (委托给 installer)
  cjc-run.py cj-pkgs list                   列出本地可用预编译包
  cjc-run.py cj-pkgs git-push [--push]      将 cj-pkgs 变更提交/推送到远程
"""

import os
import sys
import io

from .config import CJ_PKGS_DIR, _CJ_PKGS_ROOT
from .utils import print_status, format_step, log_json
from .cmd import run_cmd


# ============================================================
#  内部实现 (供 remote_cache.py 直接导入)
# ============================================================

def _resolve_pkg_path(cj_pkgs_url):
    """将 cj-pkgs:// 协议 URL 解析为本地文件路径

    格式: cj-pkgs://<project>/<version>/<hash>.cache.gz
          → {CJ_PKGS_DIR}/cache/<project>/<version>/<hash>.cache.gz
    """
    if not cj_pkgs_url.startswith("cj-pkgs://"):
        raise ValueError(f"不支持的 URL 协议: {cj_pkgs_url}")
    rel_path = cj_pkgs_url[len("cj-pkgs://"):]
    # 去掉开头的 / 
    rel_path = rel_path.lstrip("/")
    return os.path.normpath(os.path.join(CJ_PKGS_DIR, "cache", rel_path))


def cli_push(url: str) -> None:
    """从 stdin 读取数据写入 cj-pkgs 缓存"""
    data = sys.stdin.buffer.read()
    if not data:
        print_status("没有输入数据", "ERROR")
        return False
    return _push_data(url, data)


def _push_data(url: str, data: dict) -> None:
    """将数据写入 cj-pkgs 缓存"""
    dst = _resolve_pkg_path(url)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    try:
        with open(dst, "wb") as f:
            f.write(data)
        size_kb = len(data) / 1024
        print_status(f"推送完成: {dst} ({size_kb:.0f} KB)", "OK")
        return True
    except OSError as e:
        print_status(f"推送失败: {e}", "ERROR")
        return False


def cli_pull(url: str) -> None:
    """从 cj-pkgs 读取数据并写到 stdout"""
    data = _pull_data(url)
    if data is None:
        return False
    sys.stdout.buffer.write(data)
    return True


def _pull_data(url: str) -> None:
    """从 cj-pkgs 缓存读取数据"""
    src = _resolve_pkg_path(url)
    if not os.path.exists(src):
        print_status(f"缓存不存在: {src}", "WARN")
        return None
    try:
        with open(src, "rb") as f:
            return f.read()
    except OSError as e:
        print_status(f"拉取失败: {e}", "ERROR")
        return None


def cli_exists(url: str) -> None:
    """检查 cj-pkgs 中是否存在指定缓存"""
    path = _resolve_pkg_path(url)
    exists = os.path.exists(path)
    print_status(f"{'存在' if exists else '不存在'}: {path}", "OK" if exists else "INFO")
    return exists


def _exists_data(url: str) -> None:
    """检查缓存是否存在 (供 direct import)"""
    path = _resolve_pkg_path(url)
    return os.path.exists(path)


def cli_install(pkg, version="latest", source="local", prefix=None):
    """安装预编译包 (委托给 installer)"""
    from .installer import cmd_install
    args = [pkg]
    if version != "latest":
        args.append(version)
    if source == "atomgit":
        args.append("--source=atomgit")
    if prefix:
        args.append(f"--prefix={prefix}")
    cmd_install(args)


def cli_list():
    """列出本地可用预编译包"""
    from .installer import _cmd_list_packages
    _cmd_list_packages()


# ============================================================
#  Git 操作: 自动提交/推送到 cj-pkgs 远程仓库
# ============================================================

def _git_push_to_cj_pkgs(do_push=False):
    """将 cj-pkgs/packages/ 的变更提交并推送到远程仓库

    Args:
        do_push: True=commit+push, False=仅commit

    Returns:
        dict: {"committed": bool, "pushed": bool, "has_changes": bool}
    """
    result = {"committed": False, "pushed": False, "has_changes": False}

    cj_pkgs_root = _CJ_PKGS_ROOT
    if not os.path.isdir(cj_pkgs_root):
        print_status(f"cj-pkgs 仓库目录不存在: {cj_pkgs_root}", "WARN")
        return result

    git_dir = os.path.join(cj_pkgs_root, ".git")
    if not os.path.isdir(git_dir):
        print_status(f"cj-pkgs 不是 git 仓库: {cj_pkgs_root}", "WARN")
        return result

    # 检查是否有变更
    r = run_cmd(["git", "status", "--porcelain"], cwd=cj_pkgs_root)
    if not r["success"]:
        print_status(f"git status 失败: {r['stderr']}", "WARN")
        return result

    if not r["stdout"].strip():
        print_status("cj-pkgs 无变更，跳过 git 操作", "INFO")
        return result

    result["has_changes"] = True

    # git add
    r = run_cmd(["git", "add", "-A"], cwd=cj_pkgs_root)
    if not r["success"]:
        print_status(f"git add 失败: {r['stderr']}", "WARN")
        return result

    # 统计变更文件数
    r = run_cmd(["git", "diff", "--cached", "--stat"], cwd=cj_pkgs_root)
    changed_files = r["stdout"].count("\n") if r["success"] else 0
    print_status(f"git add 完成 ({changed_files} 个变更文件)", "OK")

    # git commit
    r = run_cmd(
        ["git", "commit", "-m", f"chore: auto-update prebuilt packages"],
        cwd=cj_pkgs_root
    )
    if not r["success"]:
        # 可能因为没有变更而失败 (理论上前面检查过了但再确认)
        if "nothing to commit" in r["stderr"]:
            print_status("无变更需要提交", "INFO")
            return result
        print_status(f"git commit 失败: {r['stderr']}", "WARN")
        return result

    result["committed"] = True
    print_status(f"git commit 完成: chore: auto-update prebuilt packages", "OK")

    # git push (仅当 do_push=True)
    if do_push:
        r = run_cmd(["git", "push"], cwd=cj_pkgs_root, timeout=60)
        if not r["success"]:
            print_status(f"git push 失败: {r['stderr']}", "WARN")
            return result
        result["pushed"] = True
        print_status("git push 完成，已推送到远程 cj-pkgs 仓库", "OK")

    return result


def cli_git_push(do_push=False):
    """CLI 入口: cj-pkgs git-push [--push]"""
    result = _git_push_to_cj_pkgs(do_push=do_push)
    if result["pushed"]:
        print_status("✅ 已提交并推送到远程", "OK")
    elif result["committed"]:
        print_status("✅ 已提交本地 (使用 --push 或设置 CJC_CJ_PKGS_GIT_PUSH=2 自动推送)", "INFO")
    elif not result["has_changes"]:
        print_status("ℹ️  无变更", "INFO")
    return result


# ============================================================
#  CLI 入口 (注册在 cjc-run.py 的 COMMANDS 中)
# ============================================================

def cmd_cj_pkgs(args: list) -> None:
    """CLI: cjc-run.py cj-pkgs <subcommand> [...]"""
    if not args:
        print("用法:")
        print("  cjc-run.py cj-pkgs push   <cj-pkgs://url>   推送缓存 (从 stdin)")
        print("  cjc-run.py cj-pkgs pull   <cj-pkgs://url>   拉取缓存 (到 stdout)")
        print("  cjc-run.py cj-pkgs exists <cj-pkgs://url>   检查缓存存在")
        print("  cjc-run.py cj-pkgs install <pkg> [version]  安装预编译包")
        print("  cjc-run.py cj-pkgs list                     列出可用包")
        print("  cjc-run.py cj-pkgs git-push [--push]        提交并推送 cj-pkgs 变更")
        print()
        print(f"  本地 cj-pkgs 目录: {CJ_PKGS_DIR}")
        return

    subcmd = args[0]
    subargs = args[1:]

    if subcmd == "push":
        if not subargs:
            print("用法: cjc-run.py cj-pkgs push <cj-pkgs://url>")
            print("  从 stdin 读取缓存数据并写入本地 cj-pkgs 缓存目录")
            return
        cli_push(subargs[0])

    elif subcmd == "pull":
        if not subargs:
            print("用法: cjc-run.py cj-pkgs pull <cj-pkgs://url>")
            return
        cli_pull(subargs[0])

    elif subcmd == "exists":
        if not subargs:
            print("用法: cjc-run.py cj-pkgs exists <cj-pkgs://url>")
            return
        cli_exists(subargs[0])

    elif subcmd == "install":
        if not subargs:
            print("用法: cjc-run.py cj-pkgs install <pkg> [version]")
            return
        pkg = subargs[0]
        version = subargs[1] if len(subargs) > 1 else "latest"
        source = "local"
        prefix = None
        for a in subargs[1:]:
            if a.startswith("--source="):
                source = a.split("=", 1)[1]
            elif a.startswith("--prefix="):
                prefix = a.split("=", 1)[1]
        cli_install(pkg, version, source, prefix)

    elif subcmd == "list":
        cli_list()

    elif subcmd in ("git-push", "git_push"):
        do_push = "--push" in subargs
        cli_git_push(do_push=do_push)

    else:
        print(f"未知子命令: {subcmd}")
        print("可用: push, pull, exists, install, list, git-push")
        sys.exit(1)
