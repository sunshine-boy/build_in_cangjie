"""
cjc/skills_manager.py — CangjieSkills 技能管理模块
====================================================
对接 CangjieSkills (https://gitcode.com/Cangjie-SIG/CangjieSkills)
将其中的开发技能注入到构建管线中。

CangjieSkills 目录结构:
  cangjie-toolchains/    cjc/cjpm/cjfmt/cjlint/cjcov/cjdb 工具链技能
  cangjie-std/           标准库使用技能 (collection/io/fs/net...)
  cangjie-stdx/          stdx 扩展库技能 (http/json/crypto...)
  cangjie-lang-features/ 语言特性技能 (class/generic/macro/ffi...)
  cangjie-original-docs/ 官方文档完整索引
  cangjie-regulations/   编码规范技能

能力:
  1. skills sync          下载/同步 CangjieSkills
  2. skills list          列出可用技能
  3. skills use <技能名>   为指定项目注入技能上下文
  4. 构建管线集成: 自动为 build Agent 注入相关技能
"""

import os
import sys
import json
import re
from datetime import datetime

from .config import PROJECT_ROOT
from .utils import print_status, format_step, timestamp, run_cmd, load_text, save_text, load_yaml


# === 常量 ===
SKILLS_GIT_URL = "https://gitcode.com/Cangjie-SIG/CangjieSkills.git"
SKILLS_DIR = os.path.join(PROJECT_ROOT, "references", "cangjie-skills")
SKILLS_INDEX_FILE = "skills_index.json"

# 技能分类与构建管线步骤的映射关系
SKILL_MAP = {
    "Step1":  ["project_management", "package"],
    "Step2":  ["cjpm"],
    "Step3":  ["compile_option"],
    "Step4":  ["cjc", "cjpm", "cffi.build", "macro.build"],
    "Step5":  ["unittest"],
    "Step6":  ["cjfmt", "cjlint", "cangjie-regulations"],
    "Step7":  ["cjcov"],
    "Step8":  ["cjpm"],
    "Step9":  ["cjc", "runtime"],
    "Step10": [],
}


def _get_skills_path(*subpaths):
    """获取 Skills 目录下的子路径"""
    return os.path.join(SKILLS_DIR, *subpaths)


def _skills_index_path():
    return os.path.join(SKILLS_DIR, SKILLS_INDEX_FILE)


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


def cmd_skills(args):
    """CLI 入口: cjc-run.py skills <subcommand> [options]
    
    用法:
      cjc-run.py skills sync           下载/同步 CangjieSkills
      cjc-run.py skills list           列出可用技能
      cjc-run.py skills use <技能名>    查看技能内容
      cjc-run.py skills inject <project> [version]  为项目注入技能上下文
    """
    if not args:
        print("用法: cjc-run.py skills sync|list|use|inject")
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
    else:
        print(f"未知子命令: {subcmd}")


def _cmd_skills_sync():
    """下载/同步 CangjieSkills"""
    print(format_step("同步 CangjieSkills"))
    
    if os.path.exists(SKILLS_DIR):
        print_status("正在拉取最新技能...", "STEP")
        result = run_cmd("git pull origin main", cwd=SKILLS_DIR, timeout=120, capture=True)
        if result["success"]:
            print_status("Skills 已更新", "OK")
        else:
            print_status(f"拉取失败: {result['stderr']}", "WARN")
    else:
        os.makedirs(os.path.dirname(SKILLS_DIR), exist_ok=True)
        print_status("正在首次克隆 CangjieSkills...", "STEP")
        result = run_cmd(f"git clone --depth=1 {SKILLS_GIT_URL} {SKILLS_DIR}", timeout=300, capture=True)
        if result["success"]:
            print_status("Skills 下载完成", "OK")
        else:
            print_status(f"克隆失败: {result['stderr']}", "ERROR")
            sys.exit(1)
    
    index = _build_skills_index()
    print_status(f"共 {index['total']} 个技能文件", "OK")
    
    # 按分类列出
    categories = {}
    for s in index["skills"]:
        cat = s["name"].split("/")[0] if "/" in s["name"] else "other"
        categories.setdefault(cat, []).append(s)
    
    for cat, items in sorted(categories.items()):
        print_status(f"  {cat}: {len(items)} 个技能", "INFO")


def _cmd_skills_list():
    """列出所有可用技能"""
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        print_status("Skills 未同步", "WARN")
        print("  请运行: cjc-run.py skills sync")
        return
    
    index = json.loads(load_text(index_path))
    
    print(format_step("CangjieSkills 技能清单"))
    print(f"  共 {index['total']} 个技能\n")
    
    # 按分类分组
    categories = {}
    for s in index["skills"]:
        cat = s["name"].split("/")[0] if "/" in s["name"] else "其他"
        categories.setdefault(cat, []).append(s)
    
    for cat, items in sorted(categories.items()):
        print(f"  📂 {cat}")
        for s in sorted(items, key=lambda x: x["name"]):
            desc = s.get("description", "")
            if desc:
                desc_short = desc[:60] + "..." if len(desc) > 60 else desc
                print(f"     📄 {s['name']:35s} {desc_short}")
            else:
                print(f"     📄 {s['name']}")


def _cmd_skills_use(skill_name):
    """查看技能内容"""
    index_path = _skills_index_path()
    if not os.path.exists(index_path):
        print_status("Skills 未同步", "WARN")
        return
    
    index = json.loads(load_text(index_path))
    
    # 查找技能
    matches = [s for s in index["skills"] if skill_name.lower() in s["name"].lower()]
    
    if not matches:
        print_status(f"未找到技能: {skill_name}", "WARN")
        print("  提示: 使用 cjc-run.py skills list 查看所有技能")
        return
    
    for match in matches:
        print(format_step(f"技能: {match['name']}"))
        content = load_text(match["abs_path"])
        print(content[:2000])  # 显示前 2000 字符
        if len(content) > 2000:
            print(f"\n  ... (共 {len(content)} 字符，截断显示)")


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
