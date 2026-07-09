"""CangjieSkills 存储底层 (叶模块)

O1 循环依赖消除: 原 skills_manager.py 中的存储/索引底层符号被 skill_spec.py
顶层 import，而 skills_manager 又反向延迟 import skill_spec 的 _cmd_skills_*，
形成双向循环。本模块提取存储底层为独立叶模块，让 skill_spec 与 skills_manager
都依赖它，消除循环。

本模块只承载被 skill_spec 依赖的 5 个符号:
  - SKILLS_DIR / SKILL_MAP / PROJECT_SKILL_MAP 常量
  - _get_skills_path / _skills_index_path 路径解析
  - _build_skills_index 索引构建
  - _cmd_skills_use 技能查看 (只读)

仅依赖 .config + .utils (叶节点)，确保无循环。
"""

import os
import json

from .config import PROJECT_ROOT
from .utils import print_status, format_step, timestamp
from .io_helpers import load_text, save_text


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
    "review": ["review_skill", "api_coverage", "test_mapping", "signature_check"],
}

# 项目类型 → 推荐技能映射 (v2 动态解析用)
PROJECT_SKILL_MAP = {
    "markdown": ["markdown", "parser", "plugin", "hmos-build", "hmos-project-init"],
    "mustache": ["template", "parser"],
    "pinyin": ["string", "encoding"],
    "string": ["string", "encoding"],
    "harmonyos": ["hmos-build", "hmos-project-init", "hmos-stdx", "cangjie"],
    "native": ["ffi", "cffi", "native"],
    "hello": ["basic", "project-setup"],
    "default": ["cjpm", "cjc", "compile_option"],
}


# ─── 路径解析 ──────────────────────────────────────────────────

def _get_skills_path(*subpaths):
    return os.path.join(SKILLS_DIR, *subpaths) if subpaths else SKILLS_DIR


def _skills_index_path():
    return _get_skills_path(INDEX_FILE)


# ─── 索引构建 ──────────────────────────────────────────────────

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


# ─── 只读查看 ──────────────────────────────────────────────────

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
