"""
cjc/auto_learn.py - A2 自动学习闭环
====================================
自动收集引擎未命中的编译错误 → 修复 diff，生成知识图谱草稿。

流程:
  1. Step4 编译失败 + engine 未命中 → record_miss() 记录错误快照
  2. Step10 构建成功 (run_finish 后)  → finalize_draft() 生成草稿条目
  3. 用户运行 cjc-run.py graph promote <draft_id> [目标ID] 确认入图谱

数据存储:
  .build-contexts/.auto-learn/<project_id>/<version>/miss.json   — 未命中记录
  knowledge/graph/draft/DRAFT-xxx.kv / DRAFT-xxx.md             — 自动生成的草稿
"""

import os
import re
import sys

from .config import BUILD_CONTEXT_DIR, GRAPH_DIR, DOC_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import save_json, load_json, save_yaml, load_yaml, save_text
# ================================================================
#  miss 记录存储
# ================================================================

_AUTO_LEARN_DIR = os.path.join(BUILD_CONTEXT_DIR, ".auto-learn")


def _miss_dir(project_id, version):
    """miss 记录目录: .build-contexts/.auto-learn/<project_id>/<version>/"""
    safe_project = project_id.replace("/", "-")
    return os.path.join(_AUTO_LEARN_DIR, safe_project, version)


# ================================================================
#  核心 API
# ================================================================

def record_miss(error_msg, project_id, version, src_dir=None, ver_path=None):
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


def has_miss(project_id, version):
    """检查是否存在待处理的 miss 记录"""
    miss_file = os.path.join(_miss_dir(project_id, version), "miss.json")
    return os.path.exists(miss_file)


def finalize_draft(project_id, version, src_dir=None, ver_path=None):
    """构建成功后，将 miss 记录转为知识图谱草稿 (Step10 调用)
    
    流程:
      1. 检查是否存在 pending 的 miss 记录，无则跳过
      2. 读取错���消息和项目信息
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


# ================================================================
#  补丁读取
# ================================================================

def _get_latest_patch(project_id, version, src_dir, ver_path):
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


# ================================================================
#  关键词提取
# ================================================================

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


def _extract_keywords(error_msg):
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


# ================================================================
#  标题摘要
# ================================================================

def _summarize_error(error_msg, max_len=80):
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


# ================================================================
#  草稿 ID 生成
# ================================================================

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


# ================================================================
#  MD 草稿生成
# ================================================================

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


# ================================================================
#  清理
# ================================================================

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


# ================================================================
#  CLI: 列出/管理待处理的学习草稿
# ================================================================

def cmd_auto_learn(args):
    """CLI 入口: cjc-run.py auto-learn [list|drafts|promote]
    
    用法:
      cjc-run.py auto-learn list       列出所有待处理的 miss 记录
      cjc-run.py auto-learn drafts     列出所有自动生成的草稿
    """
    if not args:
        print(format_step("自动学习闭环"))
        _print_pending_misses()
        print()
        _print_auto_drafts()
        return

    subcmd = args[0]

    if subcmd == "list":
        _print_pending_misses()
    elif subcmd == "drafts":
        _print_auto_drafts()
    else:
        print(f"未知子命令: {subcmd}")
        print("  用法: cjc-run.py auto-learn [list|drafts]")


def _print_pending_misses():
    """列出所有待处理的 miss 记录"""
    if not os.path.isdir(_AUTO_LEARN_DIR):
        print_status("无待处理的 miss 记录", "INFO")
        return

    count = 0
    for root, dirs, files in os.walk(_AUTO_LEARN_DIR):
        if "miss.json" in files:
            try:
                data = load_json(os.path.join(root, "miss.json"))
                project = data.get("project_id", "?")
                version = data.get("version", "?")
                error_preview = _summarize_error(data.get("error_msg", ""), 60)
                print_status(f"{project} v{version}: {error_preview}", "WARN")
                count += 1
            except (json.JSONDecodeError, OSError, TypeError) as e:
                log_json("auto_learn_warn", {"action": "list_miss", "file": os.path.join(root, "miss.json"), "error": str(e)})
                continue

    if count == 0:
        print_status("无待处理的 miss 记录", "INFO")
    else:
        print_status(f"共 {count} 条待处理 (下次构建成功后将自动生成草稿)", "INFO")


def _print_auto_drafts():
    """列出所有自动生成的草稿"""
    draft_dir = os.path.join(GRAPH_DIR, "draft")
    if not os.path.isdir(draft_dir):
        print_status("无草稿", "INFO")
        return

    drafts = []
    for f in os.listdir(draft_dir):
        m = re.match(r'^(DRAFT-\d+)\.kv$', f)
        if m:
            try:
                data = load_yaml(os.path.join(draft_dir, f))
                if data.get("auto_learn"):
                    drafts.append((m.group(1), data))
            except Exception as e:
                # load_yaml 内部 yaml.YAMLError 不可控, 保留 broad 但加日志
                log_json("auto_learn_warn", {"action": "list_draft", "file": f, "error": str(e)})
                continue

    if not drafts:
        print_status("无自动生成的草稿", "INFO")
        return

    print_status(f"自动生成的草稿 ({len(drafts)} 条):", "INFO")
    for draft_id, data in sorted(drafts):
        title = data.get("title", "?")
        source = f"{data.get('source_project', '?')} v{data.get('source_version', '?')}"
        print(f"    {draft_id} — {title}")
        print(f"      来源: {source}")
        print(f"      确认: cjc-run.py graph promote {draft_id} [目标ID]")
