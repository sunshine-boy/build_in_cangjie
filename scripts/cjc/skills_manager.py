"""
cjc/skills_manager.py — CangjieSkills 管理 (v2)
==================================================
管理 CangjieSkills 技能注入、索引和动态解析。

v2 新增:
  - resolve_skill_for_task(): 根据项目名和任务类型自动匹配技能
  - 子Agent 按需加载技能上下文

v3 新增 (B2 技能市场):
  - .skillspec 技能包格式: 独立的技能描述规范
  - skill create: 脚手架生成新技能
  - skill export/install: 技能包打包与安装
  - skill info/search: 技能详情与社区搜索
"""

import os
import sys
import json
import re
from datetime import datetime

from .config import PROJECT_ROOT
from .utils import print_status, format_step, timestamp, run_cmd, load_text, save_text, load_yaml

# ─── 路径定义 ──────────────────────────────────────────────────

SKILLS_DIR = os.path.join(PROJECT_ROOT, ".agents", "skills")
INDEX_FILE = "skills_index.json"
SKILL_MAP = {
    "register": ["cjpm", "cjc", "project-setup"],
    "deps": ["cjpm", "dependency"],
    "build": ["cjpm", "cjc", "cffi", "compile_option", "macro"],
    "test": ["unittest", "cjpm"],
    "verify": ["cjfmt", "cjlint", "cjcov", "cangjie-regulations"],
    "package": ["cjpm", "packaging"],
}

# 项目类型 → 推荐技能映射 (v2 动态解析用)
PROJECT_SKILL_MAP = {
    "markdown": ["markdown", "parser", "plugin"],
    "mustache": ["template", "parser"],
    "pinyin": ["string", "encoding"],
    "string": ["string", "encoding"],
    "native": ["ffi", "cffi", "native"],
    "hello": ["basic", "project-setup"],
    "default": ["cjpm", "cjc", "compile_option"],
}


# ─── 索引管理 ──────────────────────────────────────────────────

def _get_skills_path(*subpaths):
    return os.path.join(SKILLS_DIR, *subpaths) if subpaths else SKILLS_DIR


def _skills_index_path():
    return _get_skills_path(INDEX_FILE)


def _build_skills_index():
    """构建 CangjieSkills 索引"""
    if not os.path.exists(SKILLS_DIR):
        return {"status": "not_synced", "skills": []}

    # 扫描 .agents/skills 目录下的所有 skill
    skills_base = os.path.join(SKILLS_DIR, ".agents", "skills")
    if not os.path.isdir(skills_base):
        skills_base = SKILLS_DIR

    skills = []
    for root, dirs, filenames in os.walk(skills_base):
        # 跳过隐藏目录
        if any(p.startswith('.') for p in root.split(os.sep)):
            continue

        for fn in filenames:
            if fn not in ("README.md", "SKILL.md"):
                continue

            fp = os.path.join(root, fn)
            rel_path = os.path.relpath(fp, skills_base)
            skill_name = os.path.dirname(rel_path) if os.sep in rel_path else os.path.basename(root)

            content = load_text(fp)

            # 提取标题和描述
            title = ""
            desc = ""
            for line in content.split("\n"):
                if line.startswith("# ") and not title:
                    title = line[2:].strip()
                elif line.startswith("## ") and title and not desc:
                    desc = line[2:].strip()

            if not title:
                title = skill_name

            # 提取一级标题作为描述
            if not desc:
                for line in content.split("\n"):
                    if line.startswith("# ") and line[2:].strip() != title:
                        desc = line[2:].strip()
                        break

            skills.append({
                "name": skill_name,
                "title": title,
                "description": desc[:200] if desc else "",
                "path": rel_path,
                "abs_path": fp,
                "size": os.path.getsize(fp),
                "type": fn.replace(".md", ""),
            })

    index = {
        "built_at": timestamp(),
        "skills": skills,
        "total": len(skills),
    }

    save_text(_skills_index_path(), json.dumps(index, ensure_ascii=False, indent=2))
    return index


# ─── CLI 命令 ──────────────────────────────────────────────────

def cmd_skills(args):
    """CLI 入口: cjc-run.py skills <subcommand> [options]

    用法:
      cjc-run.py skills sync           下载/同步 CangjieSkills
      cjc-run.py skills list           列出可用技能
      cjc-run.py skills use <技能名>    查看技能内容
      cjc-run.py skills inject <project> [version]  为项目注入技能上下文
      cjc-run.py skills resolve <project> [task]    动态解析项目所需技能 (v2)
      cjc-run.py skills create <name>  [--dir=<path>]  脚手架生成新技能 (B2)
      cjc-run.py skills export <name>  [--out=<path>]  导出技能包 (B2)
      cjc-run.py skills install <pkg>  从包安装技能 (B2)
      cjc-run.py skills info <name>    查看技能详情含 .skillspec (B2)
      cjc-run.py skills search <query> 搜索社区技能 (B2)
    """
    if not args:
        print("用法: cjc-run.py skills sync|list|use|inject|resolve|create|export|install|info|search")
        sys.exit(1)

    subcmd = args[0]

    if subcmd == "sync":
        _cmd_skills_sync()
    elif subcmd == "list":
        _cmd_skills_list()
    elif subcmd == "use":
        skill_name = args[1] if len(args) > 1 else ""
        if not skill_name:
            print("用法: cjc-run.py skills use <技能名>")
            sys.exit(1)
        _cmd_skills_use(skill_name)
    elif subcmd == "inject":
        project_id = args[1] if len(args) > 1 else ""
        version = args[2] if len(args) > 2 else "latest"
        if not project_id:
            print("用法: cjc-run.py skills inject <project> [version]")
            sys.exit(1)
        inject_skills_to_project(project_id, version)
    elif subcmd == "resolve":
        project_id = args[1] if len(args) > 1 else ""
        task_type = args[2] if len(args) > 2 else "build"
        if not project_id:
            print("用法: cjc-run.py skills resolve <project> [task_type]")
            sys.exit(1)
        result = resolve_skill_for_task(project_id, task_type)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    # ─── B2 技能市场 ──────────────────────────────────────────
    elif subcmd == "create":
        name = args[1] if len(args) > 1 else ""
        extra_args = args[2:]
        target_dir = None
        for a in extra_args:
            if a.startswith("--dir="):
                target_dir = a.split("=", 1)[1]
        if not name:
            print("用法: cjc-run.py skills create <name> [--dir=<path>]")
            sys.exit(1)
        _cmd_skills_create(name, target_dir)
    elif subcmd == "export":
        name = args[1] if len(args) > 1 else ""
        extra_args = args[2:]
        out_path = None
        for a in extra_args:
            if a.startswith("--out="):
                out_path = a.split("=", 1)[1]
        if not name:
            print("用法: cjc-run.py skills export <name> [--out=<path>]")
            sys.exit(1)
        _cmd_skills_export(name, out_path)
    elif subcmd == "install":
        pkg = args[1] if len(args) > 1 else ""
        if not pkg:
            print("用法: cjc-run.py skills install <package_path_or_url>")
            sys.exit(1)
        _cmd_skills_install(pkg)
    elif subcmd == "info":
        name = args[1] if len(args) > 1 else ""
        if not name:
            print("用法: cjc-run.py skills info <name>")
            sys.exit(1)
        _cmd_skills_info(name)
    elif subcmd == "search":
        query = " ".join(args[1:]) if len(args) > 1 else ""
        if not query:
            print("用法: cjc-run.py skills search <query>")
            sys.exit(1)
        _cmd_skills_search(query)
    else:
        print(f"未知子命令: {subcmd}")


def _cmd_skills_sync():
    """从远程同步 CangjieSkills"""
    print(format_step("CangjieSkills 同步"))
    print_status("检查远程仓库...", "STEP")

    # 创建目录
    os.makedirs(SKILLS_DIR, exist_ok=True)

    # 尝试从远程同步
    repo_url = "https://atomgit.com/CodexBai/CangjieSkills"
    result = run_cmd(f"git clone --depth 1 {repo_url} {SKILLS_DIR}/.tmp_skills 2>/dev/null", timeout=60)

    if result["success"]:
        # 移动技能文件
        tmp_dir = os.path.join(SKILLS_DIR, ".tmp_skills")
        if os.path.exists(tmp_dir):
            for item in os.listdir(tmp_dir):
                src = os.path.join(tmp_dir, item)
                dst = os.path.join(SKILLS_DIR, item)
                if os.path.exists(dst):
                    import shutil
                    if os.path.isdir(dst):
                        shutil.rmtree(dst)
                    else:
                        os.remove(dst)
                os.rename(src, dst)
            import shutil
            shutil.rmtree(tmp_dir, ignore_errors=True)

        _build_skills_index()
        print_status("CangjieSkills 同步完成", "OK")
    else:
        print_status("远程同步失败，检查本地缓存", "WARN")
        if os.path.exists(_skills_index_path()):
            index = json.loads(load_text(_skills_index_path()))
            print_status(f"使用本地缓存: {index.get('total', 0)} 个技能", "INFO")
        else:
            print_status("本地无缓存，技能系统不可用", "ERROR")


def _cmd_skills_list():
    """列出所有可用技能"""
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        print_status("CangjieSkills 未同步，运行 cjc-run.py skills sync 同步", "WARN")
        return

    index = json.loads(load_text(index_path))
    skills = index.get("skills", [])

    print(format_step(f"CangjieSkills ({len(skills)} 个)"))

    if not skills:
        print("  无可用技能")
        return

    print(f"\n  {'名称':<20} {'标题':<30} {'类型':<10} {'大小':<8}")
    print(f"  {'─'*20} {'─'*30} {'─'*10} {'─'*8}")
    for s in sorted(skills, key=lambda x: x["name"]):
        size_str = f"{s.get('size', 0)}B"
        print(f"  {s['name']:<20} {s['title']:<30} {s['type']:<10} {size_str:<8}")


def _cmd_skills_use(skill_name):
    """查看技能内容"""
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        print_status("CangjieSkills 未同步", "WARN")
        return

    index = json.loads(load_text(index_path))

    # 查找技能
    match = None
    for s in index["skills"]:
        if skill_name.lower() in s["name"].lower() or skill_name.lower() in s["title"].lower():
            match = s
            break

    if not match:
        print_status(f"未找到技能: {skill_name}", "ERROR")
        print("  使用 cjc-run.py skills list 查看所有技能")
        return

    print(format_step(f"技能: {match['name']}"))
    print(f"  标题: {match.get('title', '')}")
    print(f"  描述: {match.get('description', '')}")
    print(f"  路径: {match.get('abs_path', '')}")
    print(f"\n{'─' * 40}")

    content = load_text(match["abs_path"])
    print(content[:2000])  # 截取前 2000 字符


# ─── 技能注入 ──────────────────────────────────────────────────

def inject_skills_to_project(project_id, version="latest", step_name=None):
    """为项目构建注入相关的 CangjieSkills 上下文

    根据构建步骤，自动选择和注入相关的技能上下文。
    返回注入的技能内容字典。
    """
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        print_status("CangjieSkills 未同步，跳过技能注入", "WARN")
        return {}

    index = json.loads(load_text(index_path))

    # 确定需要注入的技能
    if step_name and step_name in SKILL_MAP:
        skill_keys = SKILL_MAP[step_name]
    else:
        # 注入所有步骤的技能
        skill_keys = set()
        for keys in SKILL_MAP.values():
            skill_keys.update(keys)

    # 查找匹配的技能文件
    injected = {}
    for key in skill_keys:
        for s in index["skills"]:
            if key.lower() in s["name"].lower():
                content = load_text(s["abs_path"])
                injected[s["name"]] = {
                    "title": s.get("title", s["name"]),
                    "content": content[:3000],  # 截取前 3000 字符
                }
                break

    if injected:
        print_status(f"已为目标步骤注入 {len(injected)} 个技能", "OK")

    return injected


# ─── v2 新增: 动态技能解析 ────────────────────────────────────

def resolve_skill_for_task(project_name, task_type="build"):
    """根据项目名和任务类型，动态解析所需的技能 (v2)

    这是子Agent 按需加载 SKILL 的核心函数。
    会从项目名称推断技能类型，并自动注入上下文。

    Args:
        project_name: 项目名 (如 markdown4cj, mustache4cj)
        task_type: build / test / verify / package

    Returns:
        dict: {
            "resolved_skills": [技能名列表],
            "task_context": str (AtomCode 兼容的 Prompt 片段),
            "skill_contents": {技能名: 内容}
        }
    """
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        return {
            "resolved_skills": [],
            "task_context": "# CangjieSkills 未同步，无法注入技能",
            "skill_contents": {},
        }

    index = json.loads(load_text(index_path))

    # 1. 从项目名称推断技能类型
    project_lower = project_name.lower().replace("4cj", "")
    resolved_keys = set(SKILL_MAP.get(task_type, SKILL_MAP["build"]))

    # 匹配 PROJECT_SKILL_MAP
    for prefix, skills in PROJECT_SKILL_MAP.items():
        if prefix in project_lower:
            resolved_keys.update(skills)
            break

    # 2. 查找匹配的技能文件
    resolved_skills = []
    skill_contents = {}

    for key in resolved_keys:
        for s in index["skills"]:
            if key.lower() in s["name"].lower() and s["name"] not in resolved_skills:
                content = load_text(s["abs_path"])
                resolved_skills.append(s["name"])
                skill_contents[s["name"]] = {
                    "title": s.get("title", s["name"]),
                    "content": content[:3000],
                    "path": s.get("abs_path", ""),
                }
                break

    # 3. 生成任务上下文
    context_parts = [
        f"## 动态解析技能 — {project_name} / {task_type}",
        "",
        f"已加载 {len(resolved_skills)} 个技能: {', '.join(resolved_skills)}",
        "",
    ]

    for skill_name, skill_data in skill_contents.items():
        context_parts.append(f"### {skill_data['title']}")
        # 提取关键行
        lines = skill_data["content"].split("\n")
        key_lines = [l for l in lines if l.startswith(("# ", "## ", "> ", "- **", "|"))][:8]
        context_parts.extend(key_lines)
        context_parts.append("")

    task_context = "\n".join(context_parts)

    return {
        "resolved_skills": resolved_skills,
        "task_context": task_context,
        "skill_contents": skill_contents,
        "project": project_name,
        "task_type": task_type,
    }


def get_skills_for_agent(task_type="build"):
    """获取 Agent 提示词中应注入的技能内容

    用于 agent_runner.py 和 atomcode_runner.py 的 Prompt 生成。

    参数:
        task_type: build / test / verify / package

    返回:
        str: 技能上下文文本
    """
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        return ""

    index = json.loads(load_text(index_path))

    # 根据任务类型选择技能
    relevant_keys = {
        "build": ["cjpm", "cjc", "cffi", "compile_option", "macro"],
        "test": ["unittest", "cjpm"],
        "verify": ["cjfmt", "cjlint", "cjcov", "cangjie-regulations"],
        "package": ["cjpm"],
    }

    keys = relevant_keys.get(task_type, ["cjpm", "cjc"])

    context_parts = ["\n## CangjieSkills 参考\n"]

    for key in keys:
        for s in index["skills"]:
            if key.lower() in s["name"].lower():
                content = load_text(s["abs_path"])
                title = s.get("title", s["name"])

                # 提取关键命令
                cmds = re.findall(r'^(`[^`]+`|# [^#])', content, re.MULTILINE)
                cmd_text = "\n".join(cmd.strip() for cmd in cmds[:5])

                context_parts.append(f"\n### {title}\n")
                if cmd_text:
                    context_parts.append(f"关键命令:\n{cmd_text}\n")
                break

    return "\n".join(context_parts)


# ================================================================
#  B2 技能市场实质化 — .skillspec 格式 + 打包/安装/搜索
# ================================================================

# .skillspec 模板 — 技能包规范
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

# 社区技能注册表 URL (预留)
_COMMUNITY_REGISTRY_URL = "https://atomgit.com/CodexBai/CangjieSkillsRegistry"


def _cmd_skills_create(name, target_dir=None):
    """脚手架: 生成新的技能包骨架 (含 .skillspec)"""
    if not name or not re.match(r'^[a-zA-Z0-9_-]+$', name):
        print_status(f"无效的技能名: '{name}' (仅允许字母/数字/下划线/连字符)", "ERROR")
        return

    dest = target_dir or _get_skills_path(name)
    if os.path.exists(dest):
        print_status(f"目标目录已存在: {dest}", "ERROR")
        return

    os.makedirs(dest, exist_ok=True)

    # 生成 .skillspec
    spec_content = SKILLSPEC_TEMPLATE.format(
        name=name,
        title=name.replace("-", " ").replace("_", " ").title(),
        description=f"{name} CangjieSkill 技能包",
    )
    save_text(os.path.join(dest, ".skillspec"), spec_content)

    # 生成 SKILL.md
    skill_md = f"""# {name}

## 概述

{name} CangjieSkill — 由技能市场脚手架生成。

## 用法

```bash
cjc-run.py skills use {name}
```

## 配置

<!-- 在此补充技能的配置说明 -->

## 示例

<!-- 在此补充使用示例 -->
"""
    save_text(os.path.join(dest, "SKILL.md"), skill_md)

    # 生成 README.md
    readme = f"""# {name}

{name} CangjieSkill 技能包。

## 安装

```bash
cjc-run.py skills install ./{name}
```

## 发布

```bash
cjc-run.py skills export {name}
```

## 许可证

MIT
"""
    save_text(os.path.join(dest, "README.md"), readme)

    print_status(f"技能包已创建: {dest}", "OK")
    print(f"  📄 .skillspec  — 技能包清单")
    print(f"  📄 SKILL.md    — 技能内容")
    print(f"  📄 README.md   — 使用说明")
    print(f"\n  编辑 .skillspec 完善元信息后, 运行:")
    print(f"    cjc-run.py skills sync              # 重建索引")
    print(f"    cjc-run.py skills list              # 确认可见")
    print(f"    cjc-run.py skills export {name}  # 导出技能包")


def _cmd_skills_export(name, out_path=None):
    """导出技能包为可分发的 tar.gz"""
    # 查找技能
    spec_path, skill_dir = _find_skill_dir(name)
    if not skill_dir:
        return

    # 检查 .skillspec
    if not spec_path:
        print_status(f"技能 '{name}' 缺少 .skillspec, 使用默认配置导出", "WARN")
        spec_content = SKILLSPEC_TEMPLATE.format(name=name, title=name, description=name)
    else:
        spec_content = load_text(spec_path)

    # 确定导出路径
    if out_path:
        export_dir = os.path.dirname(os.path.abspath(out_path))
        os.makedirs(export_dir, exist_ok=True)
        export_name = out_path
    else:
        export_name = os.path.join(os.getcwd(), f"{name}.skillspec.tar.gz")

    # 打包
    import tarfile
    with tarfile.open(export_name, "w:gz") as tar:
        # 添加 .skillspec
        spec_info = tarfile.TarInfo(name=f"{name}/.skillspec")
        spec_bytes = spec_content.encode("utf-8")
        spec_info.size = len(spec_bytes)
        tar.addfile(spec_info, fileobj=__import__('io').BytesIO(spec_bytes))

        # 添加目录内容
        if skill_dir and os.path.isdir(skill_dir):
            for root, dirs, files in os.walk(skill_dir):
                for fn in files:
                    if fn == ".skillspec":
                        continue  # 已手动添加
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
    import tarfile
    import tempfile
    import shutil

    if not os.path.exists(pkg):
        print_status(f"技能包不存在: {pkg}", "ERROR")
        print(f"  社区注册表: {_COMMUNITY_REGISTRY_URL}")
        return

    # 解包到临时目录
    tmpdir = tempfile.mkdtemp(prefix="skill_install_")
    try:
        with tarfile.open(pkg, "r:gz") as tar:
            tar.extractall(tmpdir)

        # 查找 .skillspec
        items = os.listdir(tmpdir)
        if not items:
            print_status("技能包为空", "ERROR")
            return

        # 找到技能目录
        skill_root = None
        for item in items:
            item_path = os.path.join(tmpdir, item)
            if os.path.isdir(item_path) and os.path.exists(os.path.join(item_path, ".skillspec")):
                skill_root = item_path
                break

        if not skill_root:
            # 尝试在根目录查找
            for item in items:
                if item == ".skillspec":
                    skill_root = tmpdir
                    break

        if not skill_root:
            print_status("技能包中未找到 .skillspec", "ERROR")
            return

        # 读取技能名
        spec = load_text(os.path.join(skill_root, ".skillspec"))
        skill_name = None
        for line in spec.split("\n"):
            if line.startswith("name:"):
                skill_name = line.split(":", 1)[1].strip().strip('"').strip("'")
                break

        if not skill_name:
            skill_name = os.path.basename(skill_root)

        # 安装到 SKILLS_DIR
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

        # 重建索引
        _build_skills_index()

        print_status(f"技能已安装: {skill_name} -> {target}", "OK")
        print(f"  使用: cjc-run.py skills use {skill_name}")
        print(f"  列表: cjc-run.py skills list")

        # 执行 post_install 钩子
        for line in spec.split("\n"):
            if line.startswith("post_install:"):
                cmd = line.split(":", 1)[1].strip().strip('"')
                if cmd:
                    print_status(f"执行安装后钩子: {cmd}", "STEP")
                    result = run_cmd(cmd, cwd=target)
                    if result["success"]:
                        print_status("安装后钩子执行成功", "OK")
                    else:
                        print_status(f"安装后钩子执行失败: {result['stderr']}", "WARN")

    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _cmd_skills_info(name):
    """查看技能详情 (含 .skillspec 元信息)"""
    spec_path, skill_dir = _find_skill_dir(name)
    if not skill_dir:
        return

    print(format_step(f"技能详情: {name}"))

    # 显示 .skillspec
    if spec_path:
        spec = load_text(spec_path)
        print(f"\n  📄 .skillspec:")
        for line in spec.strip().split("\n"):
            print(f"    {line}")
    else:
        print_status("该技能无 .skillspec 元信息", "WARN")

    # 显示文件结构
    print(f"\n  📁 文件结构:")
    for root, dirs, files in os.walk(skill_dir):
        level = root.replace(skill_dir, "").count(os.sep)
        indent = "    " + "  │ " * level + "  ├─ " if level > 0 else "    "
        if level > 0:
            print(f"{indent}{os.path.basename(root)}/")
        sub_indent = "    " + "  │ " * (level + 1) + "  ├─ "
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            size = os.path.getsize(fp)
            print(f"{sub_indent}{fn} ({size:,} bytes)")


def _cmd_skills_search(query):
    """搜索社区技能"""
    print(format_step(f"技能搜索: \"{query}\""))

    # 1. 本地搜索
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

    # 2. 社区注册表搜索 (预留)
    print(f"\n  🌐 社区注册表: {_COMMUNITY_REGISTRY_URL}")
    print(f"     技能贡献指南: 提交 PR 至 {_COMMUNITY_REGISTRY_URL}/tree/main/skills")
    print(f"     安装社区技能: cjc-run.py skills install <下载的包路径>")

    # 3. 内置技能类别建议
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
        # 展示所有建议类别
        print(f"\n  💡 可创建的内置技能模板:")
        for key, suggestion in builtin_suggestions.items():
            print(f"     {suggestion['name']:<20} {suggestion['title']:<20} {suggestion['desc']}")


def _find_skill_dir(name_or_key):
    """查找技能目录和 .skillspec 路径
    
    返回: (spec_path, skill_dir)
    """
    # 1. 直接路径
    direct = _get_skills_path(name_or_key)
    if os.path.isdir(direct):
        spec = os.path.join(direct, ".skillspec")
        if not os.path.exists(spec):
            spec = None
        return spec, direct

    # 2. 通过索引查找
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
