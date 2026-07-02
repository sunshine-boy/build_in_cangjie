"""
cjc/agent_runner.py - Phase 3: Cangjie Magic AI Agent 集成模块
=================================================================

功能:
  - 通过 SKILL.md 契约驱动 AI Agent 自主执行构建
  - 生成 CangjieMagic 兼容的 @agent DSL 定义代码
  - 生成 Agent-ready 的 Prompt 模板
  - 注入 CangjieSkills + CangjieCorpus 上下文
  - 支持 Magic-CLI 自然语言触发
  - 支持 ACEHarness 工作流步骤集成
  - 构建上下文序列化/反序列化 (供 Agent 跨会话恢复)
"""

import os, sys, json
from datetime import datetime

from .config import ARCHIVES_DIR, GRAPH_DIR, BUILD_STEPS
from .utils import print_status, format_step, timestamp, load_yaml, save_yaml


def generate_agent_prompt(project_id, version, task_type="build"):
    """生成 AI Agent 可用的结构化 Prompt
    
    Args:
        project_id: 项目标识
        version: 版本号
        task_type: build / package / verify / finish
    
    Returns:
        str: 完整的 Agent Prompt (可直接喂给 Cangjie Magic / Magic-CLI)
    """
    # 加载上下文
    from .registry import _resolve_project_path
    ver_path = os.path.join(_resolve_project_path(project_id), version)
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    
    manifest = {}
    if os.path.exists(manifest_path):
        manifest = load_yaml(manifest_path)
    
    # 加载 SKILL.md
    skill_path = os.path.join(os.path.dirname(GRAPH_DIR), "SKILL.md")
    skill_content = ""
    if os.path.exists(skill_path):
        with open(skill_path, "r") as f:
            skill_content = f.read()[:3000]  # 截取前 3000 字符
    
    # 加载 CangjieSkills 上下文
    skills_context = ""
    try:
        from .skills_manager import get_skills_for_agent
        skills_context = get_skills_for_agent(task_type)
    except ImportError:
        pass
    
    # 平台检测
    import platform as sys_platform
    current_platform = f"{sys_platform.system()}-{sys_platform.machine()}"
    
    prompt_parts = [
        f"# 任务: {task_type.upper()} — {project_id} v{version}",
        "",
        "## 角色",
        "你是一个专业的仓颉语言构建工程师，负责使用 build_in_cangjie 框架完成自动化构建任务。",
        "",
        "## 当前状态",
        f"- 项目: {project_id}",
        f"- 版本: {version}",
        f"- 平台: {current_platform}",
        f"- 仓颉版本: {manifest.get('cangjie_version', 'v1.0.5')}",
        f"- 构建状态: {manifest.get('build_status', 'registered')}",
        f"- 时间: {timestamp()}",
        "",
    ]
    
    if task_type == "build":
        prompt_parts += [
            "## 任务: 完整 10 步构建",
            "",
            "请按以下步骤执行:",
            "1. 检查项目注册状态: `cjc-run.py status {project} {version}`",
            "2. 执行完整构建: `cjc-run.py build {project} {version}`",
            "3. 如果失败，使用错误引擎匹配: `cjc-run.py engine \"<error>\"`",
            "4. 应用匹配方案后，从断点恢复: `cjc-run.py build {project} {version} --resume-from=StepN`",
            "5. 构建完成后运行质量门禁: `cjc-run.py verify-build {project} {version}`",
            "6. 收尾归档: `cjc-run.py finish {project} {version} success`",
            "",
        ]
    elif task_type == "package":
        prompt_parts += [
            "## 任务: 打包归档",
            "运行: `cjc-run.py package {project} {version}`",
            "然后上传到 cj-pkgs (同级项目): `cd ../cj-pkgs && python3 release-manager upload packages/`",
        ]
    elif task_type == "verify":
        prompt_parts += [
            "## 任务: 质量门禁验证",
            "运行: `cjc-run.py verify-build {project} {version}`",
            "检查 G0-G4 所有门禁是否通过",
        ]
    
    prompt_parts += [
        "",
        "## 关键规则 (来自 SKILL.md)",
        "1. 编译失败时先匹配知识图谱，匹配不到再调试",
        "2. 依赖缺失先查预编译包 (cj-pkgs)，不要立即从头编译",
        "3. 每踩一个坑必须记录到 notes.md",
        "4. 发现新错误模式必须添加到知识图谱",
        "5. 构建中断后使用 --resume-from=StepN 恢复",
        "",
        "## 知识图谱参考",
        f"当前知识库包含 {_get_graph_count()} 条错误模式",
        "使用 `cjc-run.py engine \"<error>\"` 进行匹配 (含 RAG CangjieCorpus 兜底)",
        "",
        "## CangjieCorpus RAG 知识源",
        "engine 匹配不足时会自动查询 CangjieCorpus 官方文档。",
        "也可手动搜索: `cjc-run.py corpus search <关键词>`",
        "",
        "## 命令速查",
        "```bash",
        "cjc-run.py status {project} {version}",
        "cjc-run.py build {project} {version}",
        "cjc-run.py build {project} {version} --resume-from=StepN",
        "cjc-run.py engine \"<error message>\"",
        "cjc-run.py pre-scan {project}",
        "cjc-run.py verify-build {project} {version}",
        "cjc-run.py finish {project} {version} success",
        "cjc-run.py corpus search <关键词>",
        "cjc-run.py skills use <技能名>",
        "cjc-run.py refresh-patch {project} --auto",
        "cjc-run.py graph add --draft",
        "```",
    ]
    
    final_prompt = "\n".join(prompt_parts).format(project=project_id, version=version)
    
    # 追加 Skills 上下文
    if skills_context:
        final_prompt += "\n" + skills_context
    
    return final_prompt


def generate_cjmagic_agent_dsl(project_id, version):
    """生成 CangjieMagic 兼容的 @agent DSL 代码
    
    产出可直接用于 CangjieMagic 项目中的 Agent 定义代码，
    将 build_in_cangjie 的 10 步构建封装为 Agent 工具。
    
    Args:
        project_id: 项目标识
        version: 版本号
    
    Returns:
        str: CangjieMagic @agent DSL 代码
    """
    safe_name = project_id.replace("/", "_").replace("-", "_")
    
    dsl_code = f'''import magic.dsl.*
import magic.prelude.*
import magic.tool.*

// ============================================================
// build_in_cangjie — {project_id} v{version} 构建 Agent
// 自动生成时间: {timestamp()}
// 依赖: CangjieMagic 1.0.0+
// ============================================================

/// 执行 cjc-run.py 命令的工具
@tool
func cjc_run(args: String): String {{
    let result = Process.run("python3", ["cjc-run.py"] + args.split(" "))
    return result.stdout
}}

/// 注册并初始化项目
@tool
func init_project(): String {{
    return cjc_run("init {project_id} {version}")
}}

/// 执行完整 10 步构建 (支持 --resume-from)
@tool
func build_project(resume_from: String = ""): String {{
    let args = "build {project_id} {version}"
    let cmd = if (resume_from != "") {{ args + " --resume-from=" + resume_from }} else {{ args }}
    return cjc_run(cmd)
}}

/// 匹配错误知识图谱 + RAG CangjieCorpus 兜底
@tool
func match_error(error_msg: String): String {{
    return cjc_run("engine \\"" + error_msg + "\\"")
}}

/// 执行预扫描检查
@tool
func pre_scan_project(): String {{
    return cjc_run("pre-scan {project_id}")
}}

/// 运行 G0-G4 质量门禁
@tool
func verify_project(): String {{
    return cjc_run("verify-build {project_id}")
}}

/// 收尾归档并生成补丁
@tool
func finish_project(status: String = "success"): String {{
    return cjc_run("finish {project_id} {version} " + status)
}}

/// 搜索 CangjieCorpus 官方文档
@tool
func search_docs(query: String): String {{
    return cjc_run("corpus search \\"" + query + "\\"")
}}

/// 自动生成补丁
@tool
func generate_patches(): String {{
    return cjc_run("refresh-patch {project_id} {version} --auto")
}}

/// {project_id} v{version} 构建 Agent
@agent[
    model: "deepseek:deepseek-chat",
    system: "你是 build_in_cangjie 构建 Agent，负责仓颉项目的自动化编译。"
            + "严格按照 10 步构建流程执行：注册→依赖解析→预扫描→环境配置→编译→测试→检查→打包→部署→收尾。"
            + "编译失败时先使用 match_error 工具查询知识图谱，匹配不到再手动调试。"
            + "构建中断后使用 --resume-from 恢复。",
    tools: [init_project, build_project, match_error, pre_scan_project,
            verify_project, finish_project, search_docs, generate_patches],
]
class {safe_name}_BuildAgent {{
    /// 构建进度跟踪
    var current_step: Int64 = 0
    var build_status: String = "idle"
    
    /// 启动构建管线
    func run() -> String {{
        let result = build_project()
        this.current_step = 10
        this.build_status = "completed"
        return result
    }}
}}
'''
    return dsl_code


def generate_magic_cli_prompt(project_id, version):
    """生成 Magic-CLI 可用的自然语言触发句"""
    prompts = {
        "build": f"加载 build_in_cangjie 的 SKILL.md，然后帮我构建仓颉项目 {project_id} v{version}",
        "package": f"帮我把 {project_id} v{version} 打包并上传到 cj-pkgs",
        "verify": f"帮我对 {project_id} v{version} 运行 G0-G4 质量门禁",
        "batch": f"帮我批量构建这些仓颉项目: {project_id}，使用依赖拓扑排序确定构建顺序",
    }
    return prompts


def generate_aceharness_workflow_step(project_id, version, step_name="build"):
    """生成 ACEHarness 工作流步骤定义"""
    step = {
        "id": f"cangjie-build-{project_id.replace('/', '-')}",
        "name": f"构建 {project_id} v{version}",
        "type": "shell",
        "command": f"cd build_in_cangjie && python3 cjc-run.py build {project_id} {version}",
        "timeout": 3600,
        "retry": 2,
        "on_failure": "handoff",
        "handoff": {
            "message": f"构建 {project_id} v{version} 失败，请检查错误并使用 engine 匹配",
            "resume_command": f"python3 cjc-run.py build {project_id} {version} --resume-from=StepN",
        }
    }
    return step


def _get_graph_count():
    """获取知识图谱条目数"""
    try:
        from .engine import _load_index
        return len(_load_index())
    except:
        return 150


def cmd_agent(args):
    """CLI 入口: cjc-run.py agent [gen-prompt|gen-dsl|magic-cli|aceharness] <project> [version]"""
    if len(args) < 1:
        print("用法: cjc-run.py agent gen-prompt <project> [version]")
        print("      cjc-run.py agent gen-dsl <project> [version]")
        print("      cjc-run.py agent magic-cli <project> [version]")
        print("      cjc-run.py agent aceharness <project> [version]")
        sys.exit(1)
    
    subcmd = args[0]
    project_id = args[1] if len(args) > 1 else ""
    version = args[2] if len(args) > 2 else "latest"
    
    if not project_id:
        print("请指定项目 ID")
        sys.exit(1)
    
    if subcmd == "gen-prompt":
        print(format_step("生成 Agent Prompt"))
        prompt = generate_agent_prompt(project_id, version)
        print(prompt)
        prompt_dir = os.path.join(ARCHIVES_DIR, "_prompts")
        os.makedirs(prompt_dir, exist_ok=True)
        prompt_file = os.path.join(prompt_dir, f"{project_id.replace('/', '_')}-{version}.md")
        with open(prompt_file, "w") as f:
            f.write(prompt)
        print(f"\n  Prompt 已保存到: {prompt_file}")
    
    elif subcmd == "gen-dsl":
        print(format_step("生成 CangjieMagic Agent DSL"))
        dsl = generate_cjmagic_agent_dsl(project_id, version)
        print(dsl)
        dsl_dir = os.path.join(ARCHIVES_DIR, "_agents")
        os.makedirs(dsl_dir, exist_ok=True)
        dsl_file = os.path.join(dsl_dir, f"{project_id.replace('/', '_')}_agent.cj")
        with open(dsl_file, "w") as f:
            f.write(dsl)
        print(f"\n  DSL 已保存到: {dsl_file}")
        print(f"\n  使用方法:")
        print(f"  1. 将 {dsl_file} 复制到您的 CangjieMagic 项目 src/ 目录")
        print(f"  2. 在 cjpm.toml 中添加 magic 依赖")
        print(f"  3. 运行 cjpm run 启动 Agent")
    
    elif subcmd == "magic-cli":
        prompts = generate_magic_cli_prompt(project_id, version)
        print(format_step("Magic-CLI 自然语言触发"))
        for task, prompt in prompts.items():
            print(f"\n  [{task}]")
            print(f"  > {prompt}")
    
    elif subcmd == "aceharness":
        step = generate_aceharness_workflow_step(project_id, version)
        print(format_step("ACEHarness 工作流步骤"))
        print(json.dumps(step, ensure_ascii=False, indent=2))
    
    else:
        print(f"未知子命令: {subcmd}")
