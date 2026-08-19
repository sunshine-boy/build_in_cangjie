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
from .utils import print_status, format_step, timestamp
from .io_helpers import load_text, save_text, load_yaml
from .cmd import run_cmd

# O1 循环依赖消除: 存储底层提取到 skills_store 叶模块 (N5 重命名, 去前导下划线)
# skill_spec 不再从 skills_manager 导入, skills_manager 也不再延迟 import skill_spec
from .skills_store import (
    SKILLS_DIR, INDEX_FILE, SKILL_MAP, PROJECT_SKILL_MAP,
    CANGJIE_SKILLS_REPO, CANGJIE_BRANCHES, DEFAULT_BRANCH,
    _get_skills_path, _get_branch_path, _skills_index_path, get_active_branch,
    _build_skills_index, _cmd_skills_use,
)


# ─── CLI 命令 ──────────────────────────────────────────────────

def _parse_branch_flag(args):
    """从参数中提取 --branch=X, 返回 (branch_or_None, 剩余参数)"""
    rest = []
    branch = None
    for a in args:
        if a.startswith("--branch="):
            branch = a.split("=", 1)[1]
        else:
            rest.append(a)
    return branch, rest


def cmd_skills(args: list) -> None:
    """CLI 入口: cjc-run.py skills <subcommand> [options]

    用法:
      cjc-run.py skills sync [--branch=<cangjie-1.0.5|cangjie-1.1.3>]  下载/同步 CangjieSkills
      cjc-run.py skills list           列出可用技能 (全部已同步分支)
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
    branch, rest = _parse_branch_flag(args[1:])

    if subcmd == "sync":
        _cmd_skills_sync(branch)
    elif subcmd == "list":
        _cmd_skills_list()
    elif subcmd == "use":
        skill_name = rest[0] if rest else ""
        if not skill_name:
            print("用法: cjc-run.py skills use <技能名> [--branch=<分支>]")
            sys.exit(1)
        _cmd_skills_use(skill_name, branch)
    elif subcmd == "inject":
        project_id = rest[0] if rest else ""
        version = rest[1] if len(rest) > 1 else "latest"
        if not project_id:
            print("用法: cjc-run.py skills inject <project> [version] [--branch=<分支>]")
            sys.exit(1)
        inject_skills_to_project(project_id, version, branch=branch)
    elif subcmd == "resolve":
        project_id = rest[0] if rest else ""
        task_type = rest[1] if len(rest) > 1 else "build"
        if not project_id:
            print("用法: cjc-run.py skills resolve <project> [task_type] [--branch=<分支>]")
            sys.exit(1)
        result = resolve_skill_for_task(project_id, task_type, branch=branch)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    # ─── B2 技能市场 ──────────────────────────────────────────
    elif subcmd == "create":
        from .skill_spec import _cmd_skills_create
        name = rest[0] if rest else ""
        extra_args = rest[1:]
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
        name = rest[0] if rest else ""
        extra_args = rest[1:]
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
        pkg = rest[0] if rest else ""
        if not pkg:
            print("用法: cjc-run.py skills install <package_path_or_url>")
            sys.exit(1)
        _cmd_skills_install(pkg)
    elif subcmd == "info":
        from .skill_spec import _cmd_skills_info
        name = rest[0] if rest else ""
        if not name:
            print("用法: cjc-run.py skills info <name>")
            sys.exit(1)
        _cmd_skills_info(name)
    elif subcmd == "search":
        from .skill_spec import _cmd_skills_search
        query = " ".join(rest) if rest else ""
        if not query:
            print("用法: cjc-run.py skills search <query>")
            sys.exit(1)
        _cmd_skills_search(query)
    else:
        print(f"未知子命令: {subcmd}")


def _cmd_skills_sync(branch=None):
    """从远程同步 CangjieSkills (按分支存放 .agents/skills/<branch>/)"""
    branch = branch or get_active_branch()
    if branch not in CANGJIE_BRANCHES:
        print_status(
            f"无效分支: {branch} (可选: {', '.join(CANGJIE_BRANCHES)})", "ERROR"
        )
        return

    print(format_step(f"CangjieSkills 同步 — 分支 {branch}"))
    print_status("检查远程仓库...", "STEP")

    # 创建目录
    os.makedirs(SKILLS_DIR, exist_ok=True)

    # 从远程同步指定分支
    tmp_dir = os.path.join(SKILLS_DIR, ".tmp_skills")
    if os.path.exists(tmp_dir):
        shutil.rmtree(tmp_dir, ignore_errors=True)
    result = run_cmd(
        ["git", "clone", "--depth", "1", "--branch", branch,
         CANGJIE_SKILLS_REPO, tmp_dir],
        timeout=120,
    )

    if result["success"]:
        # 目标分支目录: .agents/skills/<branch>/
        branch_dir = _get_branch_path(branch)
        if os.path.exists(branch_dir):
            shutil.rmtree(branch_dir, ignore_errors=True)
        os.makedirs(branch_dir, exist_ok=True)

        # 只搬运仓库 .agents/skills/ 下的技能内容
        src_skills = os.path.join(tmp_dir, ".agents", "skills")
        if os.path.isdir(src_skills):
            for item in os.listdir(src_skills):
                src = os.path.join(src_skills, item)
                dst = os.path.join(branch_dir, item)
                if os.path.exists(dst):
                    if os.path.isdir(dst):
                        shutil.rmtree(dst, ignore_errors=True)
                    else:
                        os.remove(dst)
                shutil.move(src, dst)
        else:
            print_status("远程仓库缺少 .agents/skills/ 目录", "ERROR")
            shutil.rmtree(tmp_dir, ignore_errors=True)
            return

        # 记录来源分支与同步时间
        save_text(
            os.path.join(branch_dir, "SOURCE.txt"),
            f"repo: {CANGJIE_SKILLS_REPO}\nbranch: {branch}\nsynced_at: {timestamp()}\n",
        )
        shutil.rmtree(tmp_dir, ignore_errors=True)

        # 重建索引 (全量: 本地 + 所有已同步分支)
        _build_skills_index()
        print_status(f"CangjieSkills 同步完成 — 分支 {branch}", "OK")
    else:
        print_status("远程同步失败，检查本地缓存", "WARN")
        if os.path.exists(_skills_index_path()):
            index = json.loads(load_text(_skills_index_path()))
            print_status(f"使用本地缓存: {index.get('total', 0)} 个技能", "INFO")
        else:
            print_status("本地无缓存，技能系统不可用", "ERROR")


def _cmd_skills_list():
    """列出所有可用技能 (按分支分组)"""
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        print_status("CangjieSkills 未同步，运行 cjc-run.py skills sync 同步", "WARN")
        return

    index = json.loads(load_text(index_path))
    skills = index.get("skills", [])

    # 按分支分组
    from collections import OrderedDict
    groups = OrderedDict()
    for s in skills:
        b = s.get("branch", "local")
        groups.setdefault(b, []).append(s)

    for branch_name, branch_skills in groups.items():
        label = "本地技能" if branch_name == "local" else f"CangjieSkills 分支 {branch_name}"
        print(format_step(f"{label} ({len(branch_skills)} 个)"))
        if not branch_skills:
            continue
        print(f"\n  {'名称':<20} {'标题':<30} {'类型':<10} {'大小':<8}")
        print(f"  {'─'*20} {'─'*30} {'─'*10} {'─'*8}")
        for s in sorted(branch_skills, key=lambda x: x["name"]):
            size_str = f"{s.get('size', 0)}B"
            print(f"  {s['name']:<20} {s['title']:<30} {s['type']:<10} {size_str:<8}")
        print()


# ─── 技能注入 ──────────────────────────────────────────────────

# CangjieSkills 的单一技能名 (渐进披露型知识库技能)
_CANGJIE_CODING_SKILL = "cangjie-coding"


def _load_skill_index(branch=None):
    """加载技能索引; 指定分支时仅保留该分支技能 + 本地技能"""
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        return None
    index = json.loads(load_text(index_path))
    if branch:
        index["skills"] = [s for s in index["skills"]
                           if s.get("branch", "local") in (branch, "local")]
    return index


def inject_skills_to_project(project_id: str, version="latest", step_name=None, branch=None) -> dict:
    """为项目构建注入相关的 CangjieSkills 上下文

    - branch=None: 使用当前激活分支 (get_active_branch)
    - 对 CangjieSkills 的 cangjie-coding 渐进披露技能: 注入 SKILL.md 全文
      并附带知识库检索脚本路径, 由 Agent 按需查询 (P2 适配)。
    - 对本地独立技能: 按 SKILL_MAP 步骤匹配注入。
    """
    branch = branch or get_active_branch()
    index = _load_skill_index(branch)
    if index is None:
        print_status("CangjieSkills 未同步，跳过技能注入", "WARN")
        return {}

    # 确定需要注入的技能
    if step_name and step_name in SKILL_MAP:
        skill_keys = SKILL_MAP[step_name]
    else:
        # 注入所有步骤的技能
        skill_keys = set()
        for keys in SKILL_MAP.values():
            skill_keys.update(keys)

    # CangjieSkills 单技能: 渐进披露, 注入 SKILL.md 全文 + 检索脚本位置
    coding_skill = None
    for s in index["skills"]:
        if s["name"] == _CANGJIE_CODING_SKILL and s.get("branch", "local") != "local":
            coding_skill = s
            break

    injected = {}
    if coding_skill:
        content = load_text(coding_skill["abs_path"])
        skill_root = os.path.dirname(coding_skill["abs_path"])
        search_script = os.path.join(skill_root, "scripts", "search_docs.py")
        injected[coding_skill["name"]] = {
            "title": coding_skill.get("title", coding_skill["name"]),
            "branch": coding_skill.get("branch", ""),
            "content": content,  # SKILL.md 全文 (渐进披露入口)
            "search_docs": search_script if os.path.exists(search_script) else "",
            "skill_root": skill_root,
            "source": "CangjieSkills",
        }

    # 本地独立技能: 按 SKILL_MAP 匹配注入
    for key in skill_keys:
        for s in index["skills"]:
            if s.get("branch", "local") != "local":
                continue  # CangjieSkills 技能已在上面处理
            if key.lower() in s["name"].lower():
                content = load_text(s["abs_path"])
                injected[s["name"]] = {
                    "title": s.get("title", s["name"]),
                    "content": content[:3000],  # 截取前 3000 字符
                    "branch": "local",
                    "source": "local",
                }
                break

    if injected:
        print_status(f"已为目标步骤注入 {len(injected)} 个技能 (分支 {branch})", "OK")

    return injected


# ─── v2 新增: 动态技能解析 ────────────────────────────────────

def resolve_skill_for_task(project_name, task_type="build", branch=None):
    """根据项目名和任务类型，动态解析所需的技能 (v2)

    这是子Agent 按需加载 SKILL 的核心函数。
    会从项目名称推断技能类型，并自动注入上下文。

    Args:
        project_name: 项目名 (如 markdown4cj, mustache4cj)
        task_type: build / test / verify / package
        branch: CangjieSkills 分支 (None=激活分支)

    Returns:
        dict: {
            "resolved_skills": [技能名列表],
            "task_context": str (AtomCode 兼容的 Prompt 片段),
            "skill_contents": {技能名: 内容}
        }
    """
    branch = branch or get_active_branch()
    index = _load_skill_index(branch)
    if index is None:
        return {
            "resolved_skills": [],
            "task_context": "# CangjieSkills 未同步，无法注入技能",
            "skill_contents": {},
            "branch": branch,
        }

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

    # CangjieSkills 单技能: 渐进披露, 优先注入
    coding_skill = None
    for s in index["skills"]:
        if s["name"] == _CANGJIE_CODING_SKILL and s.get("branch", "local") != "local":
            coding_skill = s
            break

    if coding_skill:
        content = load_text(coding_skill["abs_path"])
        skill_root = os.path.dirname(coding_skill["abs_path"])
        search_script = os.path.join(skill_root, "scripts", "search_docs.py")
        resolved_skills.append(coding_skill["name"])
        skill_contents[coding_skill["name"]] = {
            "title": coding_skill.get("title", coding_skill["name"]),
            "content": content,
            "path": coding_skill.get("abs_path", ""),
            "branch": coding_skill.get("branch", ""),
            "search_docs": search_script if os.path.exists(search_script) else "",
            "skill_root": skill_root,
        }

    # 本地独立技能: 按 key 匹配
    for key in resolved_keys:
        for s in index["skills"]:
            if s.get("branch", "local") != "local":
                continue
            if key.lower() in s["name"].lower() and s["name"] not in resolved_skills:
                content = load_text(s["abs_path"])
                resolved_skills.append(s["name"])
                skill_contents[s["name"]] = {
                    "title": s.get("title", s["name"]),
                    "content": content[:3000],
                    "path": s.get("abs_path", ""),
                    "branch": "local",
                }
                break

    # 3. 生成任务上下文
    context_parts = [
        f"## 动态解析技能 — {project_name} / {task_type}",
        "",
        f"已加载 {len(resolved_skills)} 个技能: {', '.join(resolved_skills)}",
        f"来源分支: {branch}",
        "",
    ]

    for skill_name, skill_data in skill_contents.items():
        context_parts.append(f"### {skill_data['title']}")
        # 提取关键行
        lines = skill_data["content"].split("\n")
        key_lines = [l for l in lines if l.startswith(("# ", "## ", "> ", "- **", "|"))][:8]
        context_parts.extend(key_lines)
        if skill_data.get("search_docs"):
            context_parts.append(f"\n知识库检索: `python {skill_data['search_docs']} --query \"<符号>\"`")
        context_parts.append("")

    task_context = "\n".join(context_parts)

    return {
        "resolved_skills": resolved_skills,
        "task_context": task_context,
        "skill_contents": skill_contents,
        "project": project_name,
        "task_type": task_type,
        "branch": branch,
    }


def get_skills_for_agent(task_type="build", branch=None):
    """获取 Agent 提示词中应注入的技能内容

    用于 agent_runner.py 和 atomcode_runner.py 的 Prompt 生成。

    参数:
        task_type: build / test / verify / package
        branch: CangjieSkills 分支 (None=激活分支)

    返回:
        str: 技能上下文文本
    """
    branch = branch or get_active_branch()
    index = _load_skill_index(branch)
    if index is None:
        return ""

    # 根据任务类型选择技能
    relevant_keys = {
        "build": ["cjpm", "cjc", "cffi", "compile_option", "macro"],
        "test": ["unittest", "cjpm"],
        "verify": ["cjfmt", "cjlint", "cjcov", "cangjie-regulations"],
        "package": ["cjpm"],
        "review": ["review_skill", "api_coverage", "test_mapping", "signature_check"],
    }

    keys = relevant_keys.get(task_type, ["cjpm", "cjc"])

    context_parts = ["\n## CangjieSkills 参考\n"]

    # CangjieSkills 单技能: 注入 SKILL.md 关键指引
    coding_skill = None
    for s in index["skills"]:
        if s["name"] == _CANGJIE_CODING_SKILL and s.get("branch", "local") != "local":
            coding_skill = s
            break

    if coding_skill:
        content = load_text(coding_skill["abs_path"])
        title = coding_skill.get("title", coding_skill["name"])
        skill_root = os.path.dirname(coding_skill["abs_path"])
        search_script = os.path.join(skill_root, "scripts", "search_docs.py")
        context_parts.append(f"\n### {title} (分支 {coding_skill.get('branch', '')})\n")
        # 提取关键行
        lines = content.split("\n")
        key_lines = [l for l in lines if l.startswith(("# ", "## ", "> ", "- **"))][:10]
        context_parts.extend(key_lines)
        if os.path.exists(search_script):
            context_parts.append(f"\n知识库检索: `python {search_script} --query \"<符号>\" --max-results 2`")
        return "\n".join(context_parts)

    # 本地独立技能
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
