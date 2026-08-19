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

# CangjieSkills 仓库分支 (P1: 双分支支持)
CANGJIE_SKILLS_REPO = "https://atomgit.com/Cangjie-SIG/CangjieSkills"
CANGJIE_BRANCHES = ["cangjie-1.0.5", "cangjie-1.1.3"]
DEFAULT_BRANCH = "cangjie-1.0.5"  # 与工具链版本 (1.0.5 LTS+) 对齐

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

def get_active_branch():
    """当前激活的 CangjieSkills 分支

    优先级: 环境变量 CANGJIE_SKILLS_BRANCH > 默认分支。
    分支目录命名: .agents/skills/cangjie-1.0.5/ 等 (P1 双分支支持)。
    """
    env = os.environ.get("CANGJIE_SKILLS_BRANCH", "").strip()
    if env and env in CANGJIE_BRANCHES:
        return env
    return DEFAULT_BRANCH


def _get_skills_path(*subpaths):
    return os.path.join(SKILLS_DIR, *subpaths) if subpaths else SKILLS_DIR


def _get_branch_path(branch=None, *subpaths):
    """分支专属技能目录: .agents/skills/<branch>/[...]

    本地技能 (create/install 产出) 仍在 SKILLS_DIR 顶层; CangjieSkills
    同步内容按分支存放, 两分支可共存、互不覆盖。
    """
    branch = branch or get_active_branch()
    return os.path.join(SKILLS_DIR, branch, *subpaths) if subpaths else os.path.join(SKILLS_DIR, branch)


def _skills_index_path(branch=None):
    """技能索引路径 (固定在 SKILLS_DIR/skills_index.json, 与旧布局兼容)

    索引是全量合并: 本地技能 + 全部已同步分支, 每条记录带 branch 字段。
    branch 参数仅保留签名兼容, 不影响路径。
    """
    return _get_skills_path(INDEX_FILE)


# ─── 索引构建 ──────────────────────────────────────────────────

def _build_skills_index(branch=None):
    """构建 CangjieSkills 索引

    - branch=None: 全量扫描 —— 顶层本地技能 (create/install 产出) + 全部
      分支目录 (.agents/skills/cangjie-1.0.5|1.1.3/), 每条记录带 branch 字段。
    - branch=X:    仅重建指定分支, 保留其他分支已有记录 (同步单分支后调用)。

    索引文件固定在 SKILLS_DIR/skills_index.json (与旧布局兼容)。
    """
    if not os.path.exists(SKILLS_DIR):
        return {"status": "not_synced", "skills": []}

    skills = []

    def scan(base_dir, branch_label):
        """扫描单目录树, 提取 README.md/SKILL.md/.skillspec 技能"""
        for root, dirs, filenames in os.walk(base_dir):
            # 跳过隐藏目录 (基于目录名, 避免绝对路径含 .agents 段误判)
            dirs[:] = [d for d in dirs if not d.startswith(".")]
            rel_root = os.path.relpath(root, base_dir)
            if rel_root != "." and any(p.startswith(".") for p in rel_root.split(os.sep)):
                continue
            for fn in filenames:
                if fn not in ("README.md", "SKILL.md", ".skillspec"):
                    continue
                fp = os.path.join(root, fn)
                rel_path = os.path.relpath(fp, base_dir)
                skill_name = os.path.dirname(rel_path) if os.sep in rel_path else os.path.basename(root)
                if not skill_name:
                    skill_name = os.path.basename(root)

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
                    "branch": branch_label,
                })

    # 1. 顶层本地技能 (非隐藏、非分支目录、非索引文件)
    for item in sorted(os.listdir(SKILLS_DIR)):
        full = os.path.join(SKILLS_DIR, item)
        if not os.path.isdir(full) or item.startswith("."):
            continue
        if item in CANGJIE_BRANCHES:
            continue  # 分支目录交给第 2 步
        scan(full, "local")

    # 2. 分支目录 (指定分支或全部)
    branches = [branch] if branch else CANGJIE_BRANCHES
    for b in branches:
        bdir = os.path.join(SKILLS_DIR, b)
        if os.path.isdir(bdir):
            scan(bdir, b)

    index = {
        "built_at": timestamp(),
        "skills": skills,
        "total": len(skills),
    }

    save_text(_skills_index_path(), json.dumps(index, ensure_ascii=False, indent=2))
    return index


# ─── 只读查看 ──────────────────────────────────────────────────

def _cmd_skills_use(skill_name, branch=None):
    """查看技能内容 (branch 指定时仅在该分支内查找)"""
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        print_status("CangjieSkills 未同步", "WARN")
        return

    index = json.loads(load_text(index_path))

    # 查找技能 (分支过滤优先)
    candidates = index["skills"]
    if branch:
        candidates = [s for s in candidates if s.get("branch") == branch]

    match = None
    for s in candidates:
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
    if match.get("branch") and match["branch"] != "local":
        print(f"  分支: {match['branch']}  (来自 CangjieSkills)")
    print(f"  路径: {match.get('abs_path', '')}")
    print(f"\n{'─' * 40}")

    content = load_text(match["abs_path"])
    print(content[:2000])  # 截取前 2000 字符
