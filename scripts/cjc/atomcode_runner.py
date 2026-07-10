"""
cjc/atomcode_runner.py — AtomCode CLI 集成模块
=================================================

参考 build_in_harmonyos 的 OpenDesk 集成模式:
  1. Skill 注册 → SKILL.md 作为 Agent 契约
  2. Agent 执行 → 通过 Skill 调用 cjc-run.py 命令
  3. 上下文注入 → 知识图谱统计 + 预扫描结果
  4. 进度反馈 → 结构化状态输出

AtomCode 特有适配:
  - 生成 .atomcode/skill.yaml 技能清单
  - 生成 AtomCode 兼容的 system prompt
  - 提供 Skill context 注入（知识图谱 + 平台信息）
"""

import os, sys, json
from datetime import datetime

from .config import ARCHIVES_DIR, GRAPH_DIR
from .utils import timestamp
from .io_helpers import load_yaml


def get_atomcode_skill_context():
    """生成 AtomCode Skill 的上下文注入
    
    AtomCode 在激活 Skill 时，会将此上下文注入到 system prompt 中。
    类似 build_in_harmonyos 的 OpenDesk setting.json + context injection。
    
    Returns:
        dict: 包含知识图谱统计、平台信息、工具速查表
    """
    from .platform import detect_platform
    from .kg_index import load_index as _load_index
    
    plat = detect_platform()
    index = _load_index()
    
    return {
        "skill": {
            "name": "build_in_cangjie",
            "version": "1.0.0",
            "description": "仓颉语言 AI 智能化编译与移植框架",
        },
        "environment": {
            "platform": plat["name"],
            "arch": plat["arch"],
            "cangjie_version": plat.get("cangjie_version", "unknown"),
            "timestamp": timestamp(),
        },
        "knowledge_graph": {
            "total_entries": len(index),
            "categories": {
                "compile": sum(1 for e in index if e["category"] == "compile"),
                "link": sum(1 for e in index if e["category"] == "link"),
                "platform": sum(1 for e in index if e["category"] == "platform"),
                "dependency": sum(1 for e in index if e["category"] == "dependency"),
                "toolchain": sum(1 for e in index if e["category"] == "toolchain"),
                "runtime": sum(1 for e in index if e["category"] == "runtime"),
            },
            "match_command": "cjc-run.py engine \"<error message>\"",
        },
        "quick_reference": {
            "init": "cjc-run.py init <project> <version>",
            "build": "cjc-run.py build <project> [version]",
            "status": "cjc-run.py status <project>",
            "engine": 'cjc-run.py engine "<error>" [--platform=<name>]',
            "pre_scan": "cjc-run.py pre-scan <project>",
            "verify": "cjc-run.py verify-build <project> [version]",
            "finish": "cjc-run.py finish <project> [version] [status]",
            "platform": "cjc-run.py platform [detect|env|compat|all]",
            "dispatch": "cjc-run.py dispatch plan|run|status <proj1> [proj2...]",
        },
    }


def generate_atomcode_system_prompt(project_id=None, version=None):
    """生成 AtomCode 兼容的 system prompt
    
    当 AtomCode Agent 激活 build_in_cangjie skill 时，
    此 prompt 会被附加到 system prompt 中，引导 Agent 行为。
    """
    ctx = get_atomcode_skill_context()
    
    lines = [
        "# build_in_cangjie Skill — 已激活",
        "",
        f"当前平台: {ctx['environment']['platform']} ({ctx['environment']['arch']})",
        f"仓颉版本: {ctx['environment']['cangjie_version']}",
        f"知识图谱: {ctx['knowledge_graph']['total_entries']} 条错误模式",
        "",
        "## 核心规则",
        "",
        "1. 编译失败时，先使用 `cjc-run.py engine` 匹配知识图谱，匹配不到再手动调试",
        "2. 依赖缺失时，优先查找 cj-pkgs 预编译包",
        "3. 每踩一个坑必须记录到 notes.md",
        "4. 发现新错误模式时，使用 `cjc-run.py graph add --draft` 添加到知识图谱",
        "5. 构建中断后，使用 `--resume-from=StepN` 从断点恢复",
        "6. 严禁手动执行 cjpm build，必须通过 cjc-run.py 工具执行",
        "",
        "## 工作流程",
        "",
        "1. 检查项目注册: `cjc-run.py status <project>`",
        "2. 预扫描风险: `cjc-run.py pre-scan <project>`",
        "3. 执行构建: `cjc-run.py build <project> [version]`",
        "4. 如失败: `cjc-run.py engine \"<error>\"` → 应用方案 → 恢复构建",
        "5. 验证质量: `cjc-run.py verify-build <project>`",
        "6. 收尾归档: `cjc-run.py finish <project> [version] success`",
    ]
    
    if project_id:
        lines.insert(2, f"目标项目: {project_id} v{version or 'latest'}")
    
    return "\n".join(lines)


def generate_atomcode_skill_install_cmd():
    """生成 AtomCode Skill 安装命令
    
    类似 OpenDesk 的: opendesk skill install $SKILL_PATH
    """
    return [
        "# AtomCode Skill 安装",
        "# 方式一: 自动安装 (推荐)",
        "cd build_in_cangjie && bash scripts/setup_atomcode.sh",
        "",
        "# 方式二: 手动注册",
        "mkdir -p ~/.atomcode/skills/build_in_cangjie",
        "cp SKILL.md ~/.atomcode/skills/build_in_cangjie/",
        "cp .atomcode/skill.yaml ~/.atomcode/skills/build_in_cangjie/",
        "cp .atomcode/config.json ~/.atomcode/skills/build_in_cangjie/",
        "",
        "# 验证安装",
        "ls ~/.atomcode/skills/build_in_cangjie/",
    ]


def cmd_atomcode(args: list) -> None:
    """CLI 入口: cjc-run.py atomcode [context|prompt|install] [project] [version]"""
    if not args:
        subcmd = "context"
    else:
        subcmd = args[0]
    
    project_id = args[1] if len(args) > 1 else None
    version = args[2] if len(args) > 2 else None
    
    if subcmd == "context":
        ctx = get_atomcode_skill_context()
        print(json.dumps(ctx, ensure_ascii=False, indent=2))
    
    elif subcmd == "prompt":
        prompt = generate_atomcode_system_prompt(project_id, version)
        print(prompt)
    
    elif subcmd == "install":
        for line in generate_atomcode_skill_install_cmd():
            print(line)
    
    elif subcmd == "setup":
        # 直接执行 setup_atomcode.sh
        script = os.path.join(os.path.dirname(GRAPH_DIR), "scripts", "setup_atomcode.sh")
        if os.path.exists(script):
            import subprocess
            subprocess.run(["bash", script])
        else:
            print(f"安装脚本不存在: {script}")
    
    else:
        print("用法: cjc-run.py atomcode [context|prompt|install|setup] [project] [version]")
