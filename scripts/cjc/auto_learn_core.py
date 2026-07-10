"""cjc/auto_learn_core.py — A2 自动学习闭环: miss 记录 + 草稿生成 (拆分阶段3: 自 auto_learn.py 拆出)

机械拆分自 auto_learn.py L30-397 (miss 记录/补丁读取/关键词提取/标题摘要/草稿ID/MD草稿/清理)。
下游 `from ..auto_learn import finalize_draft/has_miss/record_miss` (step4_build/step10_finish)
经壳 re-export 透传不变。常量 _AUTO_LEARN_DIR/_CJC_KEYWORDS 下沉至此叶。
"""
import os
import re

from .config import BUILD_CONTEXT_DIR, GRAPH_DIR, DOC_DIR
from .utils import print_status, timestamp, log_json
from .io_helpers import save_json, load_json, save_yaml, load_yaml, save_text


# ─── miss 记录存储 ───

_AUTO_LEARN_DIR = os.path.join(BUILD_CONTEXT_DIR, ".auto-learn")
# 各步骤错误记录存储 (区别于 engine miss)
_STEPS_AUTO_LEARN_DIR = os.path.join(BUILD_CONTEXT_DIR, ".step-auto-learn")


def _miss_dir(project_id: str, version: str) -> str:
    """miss 记录目录: .build-contexts/.auto-learn/<project_id>/<version>/"""
    safe_project = project_id.replace("/", "-")
    return os.path.join(_AUTO_LEARN_DIR, safe_project, version)


def _step_miss_dir(project_id: str, version: str, step: str) -> str:
    """步骤错误记录目录: .build-contexts/.step-auto-learn/<step>/<project_id>/<version>/"""
    safe_project = project_id.replace("/", "-")
    return os.path.join(_STEPS_AUTO_LEARN_DIR, step, safe_project, version)


def record_step_error(step: str, error_msg: str, project_id: str, version: str,
                      details: dict = None) -> None:
    """记录任意步骤的错误 (自动学习)

    每个步骤失败时调用, 记录错误信息供后续生成知识图谱草稿。

    参数:
        step: 步骤名 (如 "Step2", "Step4", "Step8")
        error_msg: 错误信息
        project_id: 项目 ID
        version: 版本号
        details: 附加信息 (如 cjpm.toml 内容、依赖列表等)
    """
    miss_dir = _step_miss_dir(project_id, version, step)
    os.makedirs(miss_dir, exist_ok=True)

    miss_data = {
        "step": step,
        "project_id": project_id,
        "version": version,
        "error_msg": error_msg[:3000],
        "details": details or {},
        "timestamp": timestamp(),
        "status": "pending",
    }
    save_json(os.path.join(miss_dir, "miss.json"), miss_data)

    print_status(f"自动学习: 已记录 {step} 错误 ({project_id} v{version})", "INFO")
    log_json("auto_learn_step", {
        "action": "record_step_error",
        "step": step,
        "project_id": project_id,
        "version": version,
    })


def has_step_miss(project_id: str, version: str, step: str = None) -> bool:
    """检查是否存在待处理的步骤错误记录"""
    if step:
        return os.path.exists(os.path.join(_step_miss_dir(project_id, version, step), "miss.json"))
    # 检查所有步骤
    steps_dir = os.path.join(_STEPS_AUTO_LEARN_DIR)
    if not os.path.isdir(steps_dir):
        return False
    for step_name in os.listdir(steps_dir):
        if os.path.exists(os.path.join(_step_miss_dir(project_id, version, step_name), "miss.json")):
            return True
    return False


def get_step_errors_stats() -> dict:
    """获取各步骤错误统计"""
    stats = {}
    steps_dir = _STEPS_AUTO_LEARN_DIR
    if not os.path.isdir(steps_dir):
        return stats
    for step in sorted(os.listdir(steps_dir)):
        step_dir = os.path.join(steps_dir, step)
        if not os.path.isdir(step_dir):
            continue
        project_count = 0
        version_count = 0
        for proj in os.listdir(step_dir):
            proj_dir = os.path.join(step_dir, proj)
            if not os.path.isdir(proj_dir):
                continue
            project_count += 1
            for ver in os.listdir(proj_dir):
                if os.path.exists(os.path.join(proj_dir, ver, "miss.json")):
                    version_count += 1
        stats[step] = {
            "projects": project_count,
            "versions": version_count,
        }
    return stats
    """miss 记录目录: .build-contexts/.auto-learn/<project_id>/<version>/"""
    safe_project = project_id.replace("/", "-")
    return os.path.join(_AUTO_LEARN_DIR, safe_project, version)


# ─── 核心 API ───

def record_miss(error_msg: str, project_id: str, version: str, src_dir=None, ver_path=None) -> None:
    """记录引擎未命中的编译错误 (Step4 调用)

    保存错误消息、项目信息、源码目录，供后续 finalize_draft 使用。
    如果已有同项目的旧 miss 记录则覆盖。

    参数:
        error_msg: 编译错误输出文本
        project_id: 项目 ID
        version: 版本号
        src_dir: 源码目录 (可选)
        ver_path: 版本路径 (可选)
    """
    miss_dir = _miss_dir(project_id, version)
    os.makedirs(miss_dir, exist_ok=True)

    miss_data = {
        "project_id": project_id,
        "version": version,
        "error_msg": error_msg[:3000],       # 限制长度
        "timestamp": timestamp(),
        "src_dir": src_dir or "",
        "ver_path": ver_path or "",
        "status": "pending",                 # pending → drafted
    }
    save_json(os.path.join(miss_dir, "miss.json"), miss_data)

    print_status(f"自动学习: 已记录引擎未命中错误 ({project_id} v{version})", "INFO")
    log_json("auto_learn", {
        "action": "record_miss",
        "project_id": project_id,
        "version": version,
    })


def has_miss(project_id: str, version: str) -> None:
    """检查是否存在待处理的 miss 记录"""
    miss_file = os.path.join(_miss_dir(project_id, version), "miss.json")
    return os.path.exists(miss_file)


def finalize_draft(project_id: str, version: str, src_dir=None, ver_path=None) -> None:
    """构建成功后，将 miss 记录转为知识图谱草稿 (Step10 调用)

    流程:
      1. 检查是否存在 pending 的 miss 记录，无则跳过
      2. 读取错误消息和项目信息
      3. 从已生成的补丁文件提取修复 diff
      4. 从错误消息中提取匹配关键词
      5. 创建 DRAFT-xxx.kv + DRAFT-xxx.md 存入 knowledge/graph/draft/
      6. 清理 miss 记录

    参数:
        project_id: 项目 ID
        version: 版本号
        src_dir: 源码目录
        ver_path: 版本路径 (含 patches/ 子目录)
    """
    if not has_miss(project_id, version):
        return False

    miss_dir = _miss_dir(project_id, version)
    miss_file = os.path.join(miss_dir, "miss.json")

    try:
        miss_data = load_json(miss_file)
    except (OSError, ValueError) as e:
        print_status(f"自动学习: 读取 miss 记录失败: {e}", "WARN")
        return False

    error_msg = miss_data.get("error_msg", "")

    # 跳过空错误消息
    if not error_msg:
        _cleanup_miss(miss_dir)
        return False

    # 获取修复 diff 内容 (从补丁管线已生成的补丁中读取)
    patch_content = _get_latest_patch(project_id, version, src_dir, ver_path)

    # 提取关键词
    keywords = _extract_keywords(error_msg)

    # 生成草稿 ID
    draft_dir = os.path.join(GRAPH_DIR, "draft")
    os.makedirs(draft_dir, exist_ok=True)
    draft_id = _next_draft_id(draft_dir)

    # 生成标题摘要
    title = _summarize_error(error_msg)

    # 创建 KV 草稿
    solution_text = (
        f"参考修改（自动收集自 {project_id} v{version} 的修复）:\n\n"
        f"```diff\n{patch_content[:1000]}\n```\n"
        if patch_content
        else f"修复已应用于 {project_id} v{version}，请查看补丁文件确认具体修改。"
    )

    kv_data = {
        "id": draft_id,
        "title": title,
        "category": "compile",
        "severity": "error",
        "match_keywords": ", ".join(keywords),
        "root_cause": f"自动收集自 {project_id} v{version} 的编译失败修复",
        "solution": solution_text,
        "error_pattern": error_msg[:800],
        "verification": "",
        "auto_learn": True,
        "source_project": project_id,
        "source_version": version,
        "drafted_at": timestamp(),
    }
    kv_path = os.path.join(draft_dir, f"{draft_id}.kv")
    save_yaml(kv_path, kv_data)

    # 创建 MD 草稿
    md_content = _build_draft_md(draft_id, title, error_msg, patch_content,
                                  project_id, version)
    md_path = os.path.join(draft_dir, f"{draft_id}.md")
    save_text(md_path, md_content)

    # 清理 miss 记录
    _cleanup_miss(miss_dir)

    print(f"\n{'─' * 60}")
    print_status(f"📝 自动学习: 已生成知识图谱草稿 {draft_id}", "OK")
    print_status(f"  项目: {project_id} v{version}", "INFO")
    print_status(f"  错误: {title}", "INFO")
    if patch_content:
        print_status(f"  已提取修复 diff ({len(patch_content)} 字符)", "INFO")
    print_status(f"  草稿文件: {kv_path}", "INFO")
    print_status(f"  确认命令: cjc-run.py graph promote {draft_id} [目标ID]", "OK")
    print(f"{'─' * 60}\n")

    log_json("auto_learn", {
        "action": "finalize_draft",
        "project_id": project_id,
        "version": version,
        "draft_id": draft_id,
        "has_patch": bool(patch_content),
    })
    return True


# ─── 补丁读取 ───

def _get_latest_patch(project_id: str, version: str, src_dir: str, ver_path: str) -> None:
    """获取最近生成的补丁内容 (用于填充 solution)

    补丁由 finish.py → patch_pipeline.generate_patches() 在 Step10 生成。
    读取最新（编号最大）的 .patch 文件内容。

    返回:
        patch_content: 补丁文本，如无补丁返回空字符串
    """
    if not ver_path:
        return ""

    patches_dir = os.path.join(ver_path, "patches")
    if not os.path.isdir(patches_dir):
        return ""

    patch_files = sorted(
        [f for f in os.listdir(patches_dir) if f.endswith(".patch")],
        reverse=True,
    )
    if not patch_files:
        return ""

    # 取最新的补丁
    latest = patch_files[0]
    try:
        with open(os.path.join(patches_dir, latest), "r", encoding="utf-8") as f:
            content = f.read()
        # 去掉头部元数据行 (以 # 开头)
        lines = content.split("\n")
        body_lines = [l for l in lines if not l.startswith("#")]
        return "\n".join(body_lines).strip()
    except (OSError, ValueError) as e:
        log_json("auto_learn_warn", {"action": "extract_patch_body", "error": str(e)})
        return ""


# ─── 关键词提取 ───

# 仓颉编译器常见错误关键词
_CJC_KEYWORDS = [
    r'unresolved\s+(reference|symbol|identifier)',
    r'cannot\s+find',
    r'undefined\s+(reference|symbol|identifier|type)',
    r'no\s+(function|method|constructor)',
    r'type\s+mismatch',
    r'incompatible\s+types?',
    r'missing\s+(required\s+)?(field|member|parameter|argument)',
    r'expected\s+\w+\s+but\s+found',
    r'cyclic\s+dependency',
    r'duplicate\s+(definition|symbol|member)',
    r'not\s+a\s+valid\s+(type|expression|statement)',
    r'cannot\s+apply',
    r'access\s+denied',
    r'visibility',
    r'package\s+\S+\s+not\s+found',
    r'module\s+\S+\s+not\s+found',
    r'feature\s+\S+\s+is\s+not\s+enabled',
    r'is\s+deprecated',
    r'does\s+not\s+implement',
    r'abstract\s+(class|method|member)',
]


def _extract_keywords(error_msg: str) -> None:
    """从错误消息中提取匹配关键词

    策略:
      1. 匹配 CJC_KEYWORDS 正则列表中的已知模式
      2. 提取行首关键符号 (如 C001, E001)
      3. 提取双引号中的标识符
      4. 去重、限制数量
    """
    keywords = set()

    # 1. 匹配已知错误模式
    for pattern in _CJC_KEYWORDS:
        m = re.search(pattern, error_msg, re.IGNORECASE)
        if m:
            keywords.add(m.group(0).lower())

    # 2. 提取错误编号 (如 C001, E001)
    code_matches = re.findall(r'\b[CEW]\d{3}\b', error_msg)
    keywords.update(c.lower() for c in code_matches)

    # 3. 提取引号中的标识符 (符号名、类型名、函数名)
    quoted = re.findall(r'["\'`]([a-zA-Z_][a-zA-Z0-9_.]*)["\'`]', error_msg)
    keywords.update(q.lower() for q in quoted[:10])

    # 4. 提取文件扩展名线索
    ext = re.findall(r'\.(cj|cjpm|toml|yaml|json)\b', error_msg, re.IGNORECASE)
    keywords.update(e.lower() for e in ext)

    # 限制数量，去空
    result = [k for k in keywords if len(k) > 1][:20]
    return result if result else ["compile_error"]


# ─── 标题摘要 ───

def _summarize_error(error_msg: str, max_len=80) -> None:
    """从错误消息中生成简短的标题摘要"""
    # 取第一行 (去掉行号前缀)
    first_line = error_msg.split("\n")[0].strip()
    # 去掉可能的前导路径/行号 (如 /path/to/file.cj:42:)
    first_line = re.sub(r'^[^:]*:\d+:\s*', '', first_line)
    # 去掉仓颉编译器前缀
    first_line = re.sub(r'^(error|Error|ERROR)\s*[:\-]?\s*', '', first_line)

    if len(first_line) <= max_len:
        return first_line

    # 太长则截断到最后一个完整单词
    truncated = first_line[:max_len]
    last_space = truncated.rfind(" ")
    if last_space > max_len * 0.6:
        return truncated[:last_space] + "..."
    return truncated + "..."


# ─── 草稿 ID 生成 ───

def _next_draft_id(draft_dir):
    """生成下一个可用的 DRAFT-xxx ID

    扫描 draft 目录中已有的 DRAFT-xxx.kv 文件，返回下一个编号。
    示例: DRAFT-001, DRAFT-002, ...
    """
    max_num = 0
    if os.path.isdir(draft_dir):
        for f in os.listdir(draft_dir):
            m = re.match(r'^DRAFT-(\d+)\.kv$', f)
            if m:
                num = int(m.group(1))
                if num > max_num:
                    max_num = num
    return f"DRAFT-{max_num + 1:03d}"


# ─── MD 草稿生成 ───

def _build_draft_md(draft_id, title, error_msg, patch_content,
                     project_id, version):
    """生成草稿 MD 文档内容"""
    error_section = (
        f"## 错误特征\n\n```\n{error_msg[:1500]}\n```\n"
        if error_msg
        else "## 错误特征\n\n<!-- 自动学习未获取到完整错误消息 -->\n"
    )

    if patch_content:
        solution_section = (
            f"## 修复方案\n\n"
            f"以下 diff 来自 {project_id} v{version} 的实际修复:\n\n"
            f"```diff\n{patch_content[:2000]}\n```\n"
        )
    else:
        solution_section = (
            f"## 修复方案\n\n"
            f"修复已应用于 {project_id} v{version}，"
            f"请查看补丁目录确认具体修改。\n"
        )

    return f"""# {draft_id}: {title}

{error_section}

## 来源

- **项目**: {project_id}
- **版本**: {version}
- **自动收集时间**: {timestamp()}
- **状态**: 草稿 (待 promote)

{solution_section}

## 验证

<!-- 自动生成的草稿，请补充验证步骤 -->

1. 确认错误特征与编译输出一致
2. 应用修复方案后重新构建
3. 运行 `cjc-run.py graph promote {draft_id} [目标ID]` 入图谱
"""


# ─── 清理 ───

def _cleanup_miss(miss_dir):
    """清理 miss 记录目录"""
    miss_file = os.path.join(miss_dir, "miss.json")
    if os.path.exists(miss_file):
        os.remove(miss_file)
    try:
        if os.path.isdir(miss_dir):
            os.rmdir(miss_dir)
    except OSError:
        pass
