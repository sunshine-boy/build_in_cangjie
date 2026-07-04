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
import io
import shutil
import tarfile
import tempfile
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
    # SKILLS_DIR = PROJECT_ROOT/.agents/skills, 直接用 (P3-6 修复)
    skills_base = SKILLS_DIR

    skills = []
    for root, dirs, filenames in os.walk(skills_base):
        # 跳过隐藏目录
        if any(p.startswith('.') for p in root.split(os.sep)):
            continue

        for fn in filenames:
            if fn not in ("README.md", "SKILL.md", ".skillspec"):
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
        from .skill_spec import _cmd_skills_create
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
        from .skill_spec import _cmd_skills_export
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
        from .skill_spec import _cmd_skills_install
        pkg = args[1] if len(args) > 1 else ""
        if not pkg:
            print("用法: cjc-run.py skills install <package_path_or_url>")
            sys.exit(1)
        _cmd_skills_install(pkg)
    elif subcmd == "info":
        from .skill_spec import _cmd_skills_info
        name = args[1] if len(args) > 1 else ""
        if not name:
            print("用法: cjc-run.py skills info <name>")
            sys.exit(1)
        _cmd_skills_info(name)
    elif subcmd == "search":
        from .skill_spec import _cmd_skills_search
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
    repo_url = "https://atomgit.com/Cangjie-SIG/CangjieSkills"
    result = run_cmd(["git", "clone", "--depth", "1", repo_url, f"{SKILLS_DIR}/.tmp_skills"], timeout=60)

    if result["success"]:
        # 移动技能文件
        tmp_dir = os.path.join(SKILLS_DIR, ".tmp_skills")
        if os.path.exists(tmp_dir):
            for item in os.listdir(tmp_dir):
                src = os.path.join(tmp_dir, item)
                dst = os.path.join(SKILLS_DIR, item)
                if os.path.exists(dst):
                    if os.path.isdir(dst):
                        shutil.rmtree(dst, ignore_errors=True)
                    else:
                        os.remove(dst)
                os.rename(src, dst)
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

    # 匹配 PROJECT_SKILL_MAP — 所有匹配前缀的技能都会累加 (P3-6 修复: 移除 break)
    for prefix, skills in PROJECT_SKILL_MAP.items():
        if prefix in project_lower:
            resolved_keys.update(skills)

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


# B2 技能市场功能已移至 cjc/skill_spec.py (路线图 G1 拆分)
