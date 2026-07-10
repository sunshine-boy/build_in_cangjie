"""cjc/version_mgr.py — 版本号自动管理 (P1-6)

提供单源版本号 + 统一 bump 命令。
单源文件: PROJECT_ROOT/VERSION

自动检测并更新的文件:
  - pyproject.toml
  - CHANGELOG.md (新版本标题)
  - Dockerfile (LABEL version)
  - skill.yaml (如果存在)

用法:
  cjc-run.py version                 显示当前版本
  cjc-run.py version bump [type]     bump 版本 (major/minor/patch)
  cjc-run.py version set <version>   设为指定版本
"""

import os
import re
import sys

from .config import PROJECT_ROOT
from .utils import print_status, format_step
from .io_helpers import save_text, load_text


VERSION_FILE = os.path.join(PROJECT_ROOT, "VERSION")

# 受版本管理影响的文件 (相对于 PROJECT_ROOT)
_VERSION_FILES = [
    # (路径, regex, 替换模板)
    ("pyproject.toml", r'^version\s*=\s*"[^"]+"', 'version = "{version}"'),
    ("Dockerfile", r'LABEL org\.opencontainers\.image\.version="[^"]+"',
     'LABEL org.opencontainers.image.version="{version}"'),
]


def _read_current_version() -> str:
    """从 VERSION 文件或 pyproject.toml 读取当前版本"""
    if os.path.exists(VERSION_FILE):
        return load_text(VERSION_FILE).strip()

    # 回退: 从 pyproject.toml 读取
    pyproject = os.path.join(PROJECT_ROOT, "pyproject.toml")
    if os.path.exists(pyproject):
        content = load_text(pyproject)
        m = re.search(r'^version\s*=\s*"([^"]+)"', content, re.MULTILINE)
        if m:
            return m.group(1)
    return "0.0.0"


def _write_version_file(version: str) -> None:
    """写入 VERSION 单源文件"""
    save_text(VERSION_FILE, version + "\n")
    print_status(f"VERSION: {version}", "OK")


def _parse_semver(version: str) -> tuple:
    """解析 semver 版本号 (major, minor, patch)"""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)", version)
    if not m:
        raise ValueError(f"无效的版本号格式: {version} (需要 semver x.y.z)")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _bump_version(version: str, bump_type: str) -> str:
    """按类型 bump 版本号"""
    major, minor, patch = _parse_semver(version)
    if bump_type == "major":
        return f"{major + 1}.0.0"
    elif bump_type == "minor":
        return f"{major}.{minor + 1}.0"
    elif bump_type == "patch":
        return f"{major}.{minor}.{patch + 1}"
    else:
        raise ValueError(f"不支持的 bump 类型: {bump_type} (可选: major/minor/patch)")


def _update_files(version: str, dry_run: bool = False) -> list:
    """更新所有版本文件，返回变更列表"""
    changes = []
    for file_rel, pattern, tmpl in _VERSION_FILES:
        fpath = os.path.join(PROJECT_ROOT, file_rel)
        if not os.path.exists(fpath):
            continue
        content = load_text(fpath)
        replacement = tmpl.format(version=version)
        if re.search(pattern, content, re.MULTILINE):
            new_content = re.sub(pattern, replacement, content, flags=re.MULTILINE)
            if new_content != content:
                changes.append((file_rel, fpath))
                if not dry_run:
                    save_text(fpath, new_content)
                    print_status(f"更新 {file_rel}: {version}", "OK")
                else:
                    print_status(f"[DRY-RUN] 更新 {file_rel}: {version}", "INFO")
    return changes


def cmd_version(args: list) -> None:
    """CLI: cjc-run.py version [bump|set] [...]"""
    if not args:
        # 显示当前版本
        v = _read_current_version()
        print(f"当前版本: {v}")
        # 来源信息
        if os.path.exists(VERSION_FILE):
            print(f"  来源: VERSION (PROJECT_ROOT/VERSION)")
        else:
            print(f"  来源: pyproject.toml (VERSION 文件不存在)")
        return

    subcmd = args[0]

    if subcmd == "bump":
        bump_type = args[1] if len(args) > 1 else "patch"
        if bump_type not in ("major", "minor", "patch"):
            print(f"不支持的 bump 类型: {bump_type} (可选: major/minor/patch)")
            sys.exit(1)

        current = _read_current_version()
        new_version = _bump_version(current, bump_type)
        print(f"  {current} → {new_version} ({bump_type})")

        # 写入 VERSION 文件 (单源)
        _write_version_file(new_version)
        # 更新所有版本文件
        _update_files(new_version)

        # 更新 CHANGELOG 头部
        from .changelog_gen import _add_version_header
        _add_version_header(new_version)

        print_status(f"版本已更新: {current} → {new_version}", "OK")
        print()
        print("  下一步建议:")
        print("    1. 编辑 CHANGELOG.md 补充变更内容")
        print("    2. python3 cjc-run.py changelog generate  从 git log 生成条目")
        print("    3. git commit -am 'chore: bump v{current} → v{new_version}'")
        print(f"    4. git tag v{new_version}")

    elif subcmd == "set":
        if len(args) < 2:
            print("用法: cjc-run.py version set <x.y.z>")
            sys.exit(1)
        new_version = args[1]
        if not re.match(r"^\d+\.\d+\.\d+$", new_version):
            print(f"无效版本号: {new_version} (需要 semver x.y.z)")
            sys.exit(1)

        current = _read_current_version()
        print(f"  {current} → {new_version}")

        _write_version_file(new_version)
        _update_files(new_version)

        from .changelog_gen import _add_version_header
        _add_version_header(new_version)

        print_status(f"版本已设为: {new_version}", "OK")

    elif subcmd == "show":
        print(_read_current_version())

    else:
        print(f"未知子命令: {subcmd}")
        print("用法: cjc-run.py version [bump|set|show]")
        sys.exit(1)
