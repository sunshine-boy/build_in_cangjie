"""
cjc/skill_spec.py — B2 技能市场 (.skillspec 格式 + 打包/安装/搜索)
====================================================================
从 skills_manager.py 拆分 (路线图 G1), 负责技能包市场功能。

功能:
  - .skillspec 格式定义 & 脚手架生成
  - 技能包导出 (.skillspec.tar.gz)
  - 技能包安装 (从 tar.gz)
  - 技能信息展示 & 搜索
"""

import os
import sys
import re
import io
import json
import tarfile
import tempfile
import shutil

from .config import PROJECT_ROOT
from .skills_store import (
    SKILLS_DIR, _get_skills_path, _skills_index_path,
    _build_skills_index, _cmd_skills_use,
)
from .utils import print_status, format_step, timestamp
from .io_helpers import load_text, save_text, load_yaml
from .cmd import run_cmd


# ================================================================
#  .skillspec 模板
# ================================================================

SKILLSPEC_TEMPLATE = """\
# .skillspec — CangjieSkill 技能包清单
# 技能包名 (全局唯一)
name: "{name}"
# 可读标题
title: "{title}"
# 简短描述
description: "{description}"
# 版本号 (遵循 semver)
version: "1.0.0"
# 作者/维护者
author: ""
# 技能类型: build/test/verify/package/ffi/debug/general
type: "general"
# 兼容的仓颉版本
cangjie_versions: [">=1.0.5"]
# 平台: any/linux/macos/windows
platform: "any"
# 依赖的其他技能包名
dependencies: []
# 构建步骤映射: 此技能注入到哪些步骤
steps: ["Step4", "Step5"]
# 标签 (便于搜索)
tags: ["cangjie", "{name}"]
# 安装钩子 (可选): 安装后执行的命令
post_install: ""
"""

# 待定: 社区注册表 URL (当前使用本地目录)
_COMMUNITY_REGISTRY_URL = ""


def _find_skill_dir(name_or_key):
    """查找技能目录和 .skillspec 路径

    返回: (spec_path, skill_dir)
    """
    direct = _get_skills_path(name_or_key)
    if os.path.isdir(direct):
        spec = os.path.join(direct, ".skillspec")
        if not os.path.exists(spec):
            spec = None
        return spec, direct

    index_path = _skills_index_path()
    if os.path.exists(index_path):
        index = json.loads(load_text(index_path))
        for s in index.get("skills", []):
            if name_or_key.lower() in s["name"].lower():
                abs_path = s.get("abs_path", "")
                if abs_path:
                    skill_dir = os.path.dirname(abs_path)
                    spec = os.path.join(skill_dir, ".skillspec")
                    if not os.path.exists(spec):
                        spec = None
                    return spec, skill_dir

    print_status(f"未找到技能: {name_or_key}", "ERROR")
    print("  使用 cjc-run.py skills list 查看所有技能")
    print("  使用 cjc-run.py skills create <name> 创建新技能")
    return None, None


def _cmd_skills_create(name: str, target_dir=None) -> None:
    """脚手架: 生成新的技能包骨架 (含 .skillspec)"""
    if not name or not re.match(r'^[a-zA-Z0-9_-]+$', name):
        print_status(f"无效的技能名: '{name}' (仅允许字母/数字/下划线/连字符)", "ERROR")
        return

    dest = target_dir or _get_skills_path(name)
    if os.path.exists(dest):
        print_status(f"目标目录已存在: {dest}", "ERROR")
        return

    os.makedirs(dest, exist_ok=True)
    spec_content = SKILLSPEC_TEMPLATE.format(
        name=name,
        title=name.replace("-", " ").replace("_", " ").title(),
        description=f"{name} CangjieSkill 技能包",
    )
    save_text(os.path.join(dest, ".skillspec"), spec_content)

    for fn, content in [
        ("SKILL.md", f"# {name}\n\n## 概述\n\n{name} CangjieSkill — 由技能市场脚手架生成。\n"),
        ("README.md", f"# {name}\n\n{name} CangjieSkill 技能包。\n\n## 安装\n```bash\ncjc-run.py skills install ./{name}\n```\n"),
    ]:
        save_text(os.path.join(dest, fn), content)

    print_status(f"技能包已创建: {dest}", "OK")
    print(f"  📄 .skillspec  — 技能包清单")
    print(f"  📄 SKILL.md    — 技能内容")
    print(f"  📄 README.md   — 使用说明")
    print(f"\n  编辑 .skillspec 完善元信息后, 运行:")
    print(f"    cjc-run.py skills sync              # 重建索引")
    print(f"    cjc-run.py skills list              # 确认可见")
    print(f"    cjc-run.py skills export {name}  # 导出技能包")


def _cmd_skills_export(name: str, out_path=None) -> None:
    """导出技能包为可分发的 tar.gz"""
    spec_path, skill_dir = _find_skill_dir(name)
    if not skill_dir:
        return

    if not spec_path:
        print_status(f"技能 '{name}' 缺少 .skillspec, 使用默认配置导出", "WARN")
        spec_content = SKILLSPEC_TEMPLATE.format(name=name, title=name, description=name)
    else:
        spec_content = load_text(spec_path)

    if out_path:
        export_dir = os.path.dirname(os.path.abspath(out_path))
        os.makedirs(export_dir, exist_ok=True)
        export_name = out_path
    else:
        export_name = os.path.join(os.getcwd(), f"{name}.skillspec.tar.gz")

    with tarfile.open(export_name, "w:gz") as tar:
        spec_info = tarfile.TarInfo(name=f"{name}/.skillspec")
        spec_bytes = spec_content.encode("utf-8")
        spec_info.size = len(spec_bytes)
        tar.addfile(spec_info, fileobj=io.BytesIO(spec_bytes))

        if skill_dir and os.path.isdir(skill_dir):
            for root, dirs, files in os.walk(skill_dir):
                for fn in files:
                    if fn == ".skillspec":
                        continue
                    fp = os.path.join(root, fn)
                    arcname = os.path.relpath(fp, os.path.dirname(skill_dir))
                    tar.add(fp, arcname=arcname)

    size = os.path.getsize(export_name)
    print_status(f"技能包已导出: {export_name} ({size:,} bytes)", "OK")
    print(f"  技能: {name}")
    print(f"  安装: cjc-run.py skills install {export_name}")
    print(f"  发布: 上传至 {_COMMUNITY_REGISTRY_URL}")


def _cmd_skills_install(pkg):
    """从包安装技能"""
    if not os.path.exists(pkg):
        print_status(f"技能包不存在: {pkg}", "ERROR")
        print(f"  社区注册表: {_COMMUNITY_REGISTRY_URL}")
        return

    tmpdir = tempfile.mkdtemp(prefix="skill_install_")
    try:
        with tarfile.open(pkg, "r:gz") as tar:
            # P2-1: 走统一安全解压入口, 含 3.9-3.11 手动校验回退
            # 旧代码 tar.extractall(tmpdir, filter='data') 绕过 security._safe_extractall
            # 在 Python 3.9 (本框架最低支持版本) 上无 filter 参数会抛 TypeError
            from .security import _safe_extractall
            _safe_extractall(tar, tmpdir)

        items = os.listdir(tmpdir)
        if not items:
            print_status("技能包为空", "ERROR")
            return

        skill_root = None
        for item in items:
            item_path = os.path.join(tmpdir, item)
            if os.path.isdir(item_path) and os.path.exists(os.path.join(item_path, ".skillspec")):
                skill_root = item_path
                break
        if not skill_root:
            for item in items:
                if item == ".skillspec":
                    skill_root = tmpdir
                    break
        if not skill_root:
            print_status("技能包中未找到 .skillspec", "ERROR")
            return

        spec = load_text(os.path.join(skill_root, ".skillspec"))
        skill_name = None
        for line in spec.split("\n"):
            if line.startswith("name:"):
                skill_name = line.split(":", 1)[1].strip().strip('"').strip("'")
                break
        if not skill_name:
            skill_name = os.path.basename(skill_root)

        target = _get_skills_path(skill_name)
        if os.path.exists(target):
            print_status(f"技能 '{skill_name}' 已存在, 是否覆盖? (y/N): ", "WARN")
            choice = input().strip().lower()
            if choice != "y":
                print_status("取消安装", "INFO")
                return
            shutil.rmtree(target)

        os.makedirs(target, exist_ok=True)
        for item in os.listdir(skill_root):
            src = os.path.join(skill_root, item)
            dst = os.path.join(target, item)
            if os.path.isdir(src):
                shutil.copytree(src, dst)
            else:
                shutil.copy2(src, dst)

        _build_skills_index()
        print_status(f"技能已安装: {skill_name} -> {target}", "OK")
        print(f"  使用: cjc-run.py skills use {skill_name}")
        print(f"  列表: cjc-run.py skills list")

        # post_install 钩子 (白名单安全校验)
        _SAFE_POST_INSTALL_CMDS = {"cj-pkgs", "echo", "ln", "mkdir", "cp", "chmod"}
        for line in spec.split("\n"):
            if line.startswith("post_install:"):
                cmd_raw = line.split(":", 1)[1].strip().strip('"')
                if cmd_raw:
                    cmd_base = cmd_raw.split()[0] if cmd_raw.split() else ""
                    if cmd_base not in _SAFE_POST_INSTALL_CMDS:
                        print_status(f"post_install 命令不在白名单中, 已跳过: {cmd_raw}", "WARN")
                        continue
                    print_status(f"执行安装后钩子: {cmd_raw}", "STEP")
                    result = run_cmd(cmd_raw, cwd=target)
                    if result["success"]:
                        print_status("安装后钩子执行成功", "OK")
                    else:
                        print_status(f"安装后钩子执行失败: {result['stderr']}", "WARN")

    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _cmd_skills_info(name: str) -> None:
    """查看技能详情 (含 .skillspec 元信息)"""
    spec_path, skill_dir = _find_skill_dir(name)
    if not skill_dir:
        return

    print(format_step(f"技能详情: {name}"))

    if spec_path:
        spec = load_text(spec_path)
        print(f"\n  📄 .skillspec:")
        for line in spec.strip().split("\n"):
            print(f"    {line}")
    else:
        print_status("该技能无 .skillspec 元信息", "WARN")

    print(f"\n  📁 文件结构:")
    for root, dirs, files in os.walk(skill_dir):
        level = root.replace(skill_dir, "").count(os.sep)
        if level > 0:
            indent = "    " + "  │ " * level + "  ├─ "
            print(f"{indent}{os.path.basename(root)}/")
        sub_indent = "    " + "  │ " * (level + 1) + "  ├─ "
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            print(f"{sub_indent}{fn} ({os.path.getsize(fp):,} bytes)")


def _cmd_skills_search(query):
    """搜索社区技能"""
    print(format_step(f"技能搜索: \"{query}\""))

    index_path = _skills_index_path()
    local_matches = []
    if os.path.exists(index_path):
        index = json.loads(load_text(index_path))
        q = query.lower()
        for s in index.get("skills", []):
            if q in s["name"].lower() or q in s["title"].lower() or q in s.get("description", "").lower():
                local_matches.append(s)

    if local_matches:
        print(f"\n  📦 本地匹配 ({len(local_matches)} 个):")
        for s in local_matches[:10]:
            print(f"    {s['name']:<20} — {s['title']:<30} [{s.get('type', '?')}]")
    else:
        print(f"\n  📦 本地无匹配")

    print(f"\n  🌐 社区注册表: {_COMMUNITY_REGISTRY_URL}")
    print(f"     安装社区技能: cjc-run.py skills install <下载的包路径>")

    builtin_suggestions = {
        "ffi": {"name": "ffi-adapter", "title": "FFI 适配技能", "desc": "Cangjie FFI 绑定与跨语言调用"},
        "debug": {"name": "concurrent-debug", "title": "并发调试技能", "desc": "仓颉并发编程调试与诊断"},
        "macro": {"name": "macro-pro", "title": "宏编程技能", "desc": "仓颉宏定义与元编程"},
        "serialize": {"name": "serialization", "title": "序列化技能", "desc": "JSON/YAML/Protobuf 序列化"},
        "network": {"name": "networking", "title": "网络编程技能", "desc": "HTTP/TCP/UDP 网络编程"},
    }
    q = query.lower()
    for key, suggestion in builtin_suggestions.items():
        if q in key or q in suggestion["title"].lower():
            print(f"\n  💡 推荐创建: cjc-run.py skills create {suggestion['name']}")
            print(f"     {suggestion['title']} — {suggestion['desc']}")
            break
    else:
        print(f"\n  💡 可创建的内置技能模板:")
        for key, suggestion in builtin_suggestions.items():
            print(f"     {suggestion['name']:<20} {suggestion['title']:<20} {suggestion['desc']}")
