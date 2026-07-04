"""
cjc/dispatch_report.py — 批量调度报告生成 (自 dispatch_v2.py 拆分)
====================================================================
G1 拆分: 从 ~750 行的 dispatch_v2.py 中独立出报告相关函数。

功能:
  - _generate_batch_report()      生成批量构建报告
  - generate_atomcode_tasklist()  生成 AtomCode 子任务清单
"""

import os
from datetime import datetime

from .config import ARCHIVES_DIR
from .utils import timestamp


def _generate_batch_report(project_status, output_dir=None):
    """生成批量构建报告"""
    if not output_dir:
        output_dir = os.path.join(ARCHIVES_DIR, "_batch_reports")
    os.makedirs(output_dir, exist_ok=True)

    now = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_path = os.path.join(output_dir, f"batch-report-{now}.md")

    total = len(project_status)
    success = sum(1 for s in project_status.values() if s.get("status") in ("success", "verified"))
    failed = sum(1 for s in project_status.values() if s.get("status") in ("failed", "rejected"))
    verified = sum(1 for s in project_status.values() if s.get("status") == "verified")
    rejected = sum(1 for s in project_status.values() if s.get("status") == "rejected")

    lines = [
        f"# 批量构建报告",
        f"",
        f"**时间**: {timestamp()}",
        f"**结果**: {success}/{total} 通过, {failed}/{total} 失败",
        f"**质量**: {verified} 已验证, {rejected} 打回 (超过重试上限)",
        f"",
        "## 通过项目",
        "",
    ]

    for pid, status in project_status.items():
        if status.get("status") in ("success", "verified"):
            icon = "✅" if status.get("status") == "verified" else "🟢"
            retries = status.get("retries", 0)
            lines.append(
                f"- {icon} {pid}: {status.get('steps_completed', '?')}步完成 "
                f"({'已验证' if status.get('status') == 'verified' else '已构建'})"
                + (f" (重试 {retries} 次)" if retries else "")
            )

    lines += ["", "## 失败/打回项目", ""]

    for pid, status in project_status.items():
        if status.get("status") in ("failed", "rejected"):
            icon = "🔴" if status.get("status") == "rejected" else "❌"
            detail = status.get("failed_at") or status.get("error") or "unknown"
            gate_fail = status.get("last_failed_gates", [])
            lines.append(f"- {icon} {pid}: {status.get('status')} ({detail})")
            if gate_fail:
                lines.append(f"  打回门禁: {', '.join(gate_fail)}")
            resume = status.get("resume_cmd", "")
            if resume:
                lines.append(f"  恢复: `{resume}`")

    verify_attempts = sum(
        len(s.get("verify_history", [])) for s in project_status.values()
    )

    lines += [
        "",
        "---",
        f"| 指标 | 数据 |",
        f"|------|------|",
        f"| 总项目 | {total} |",
        f"| 通过率 | {success}/{total} ({int(success/max(total,1)*100)}%) |",
        f"| 门禁验证次数 | {verify_attempts} |",
        f"| 打回重做 | {rejected} |",
        f"*由 build_in_cangjie Phase 3 批量调度 + 质量门禁自动检查生成*",
    ]

    with open(report_path, "w") as f:
        f.write("\n".join(lines) + "\n")

    return report_path


def generate_atomcode_tasklist(projects, output_path=None):
    """生成 AtomCode 子任务清单 — 供 AtomCode 主 Agent 拆分子 Agent 协作

    产出格式: 每个项目一个子任务块，含 SKILL 加载指令 + 构建命令 + 质量检查标准。
    AtomCode 主 Agent 读取此清单后, 可为每个子任务 spawn 独立 sub-agent。

    Args:
        projects: [{"id": "json4cj", "version": "0.1.0", "upstream_lang": "C++"}, ...]
        output_path: 输出文件路径 (可选)

    Returns:
        str: Markdown 格式的子任务清单
    """
    lines = [
        "# AtomCode 子任务清单 — 仓颉批量编译协作",
        "",
        "> **生成时间**: " + timestamp(),
        f"> **子任务数**: {len(projects)}",
        "> **协作模式**: 主 Agent 拆分子 Agent, 每个子 Agent 独立加载 SKILL 编译一个软件",
        "> **质量要求**: 子任务完成后主 Agent 运行质量门禁检查, 不通过打回重做 (最多3次)",
        "",
        "---",
        "",
        "## 协作流程",
        "",
        "1. 主 Agent 读取本清单, 按依赖拓扑顺序分配子任务",
        "2. 每个子 Agent 收到一份独立的任务卡片 (下方), 并加载 build_in_cangjie SKILL.md",
        "3. 子 Agent 完成编译后返回结果给主 Agent",
        "4. 主 Agent 运行 `cjc-run.py verify-build <project>` 检查 G0-G5 质量门禁",
        "5. 质量不达标 → 打回重做 (最多 3 次) → 仍不达标标记为 rejected",
        "6. 全部通过后主 Agent 生成批量报告",
        "",
        "---",
        "",
    ]

    for i, proj in enumerate(projects, 1):
        pid = proj.get("id", proj.get("project_id", f"project-{i}"))
        ver = proj.get("version", "0.1.0")
        lang = proj.get("upstream_lang", proj.get("source_lang", "C"))
        desc = proj.get("description", f"{pid} 仓颉移植")

        lines += [
            f"## 子任务 #{i}: {pid} v{ver}",
            "",
            f"### 任务卡片 (复制给子 Agent)",
            "",
            "```text",
            f"你是一个仓颉编译协作者, 请加载 build_in_cangjie SKILL.md, 然后完成以下任务:",
            "",
            f"## 任务",
            f"编译仓颉项目 {pid} v{ver} ({lang} → 仓颉)",
            f"描述: {desc}",
            "",
            "## 步骤",
            f"1. 检查注册状态: cjc-run.py status {pid}",
            f"2. 预扫描风险:   cjc-run.py pre-scan {pid}",
            f"3. 执行构建:     cjc-run.py build {pid} {ver}",
            "4. 如果失败:",
            "   a. cjc-run.py engine \"<error>\" (知识图谱匹配)",
            "   b. 应用方案后 --resume-from=StepN 恢复",
            "5. 构建成功 → 回报主 Agent",
            "",
            "## 关键规则 (SKILL.md)",
            "- 编译失败先匹配知识图谱 (274条), 匹配不到再调试",
            "- 依赖缺失先查 cj-pkgs 预编译包, 不要立即从头编译",
            "- 每踩一个坑记录到 notes.md",
            "- 发现新错误模式添加到知识图谱",
            "- 构建中断使用 HANDOFF 协议恢复",
            "",
            "## 完成标志",
            f"- cjc-run.py status {pid} → build_status: success",
            "- 产物位于 archives/ 目录",
            "- notes.md 含完整构建日志",
            "```",
            "",
            "### 质量检查标准 (主 Agent 使用)",
            "",
            "| 门禁 | 标准 | 检查命令 |",
            "|------|------|----------|",
            "| G0 | 干净构建通过 | `cjc-run.py verify-build {pid}` |",
            "| G1 | 产物完整性 | 同上 |",
            "| G2 | 功能可用性 | 同上 |",
            "| G3 | 可移植性 (≥2平台) | 同上 |",
            "| G4 | 档案完整性 | 同上 |",
            "| G5 | 知识图谱完整性 | 同上 |",
            "",
            "> 任意门禁 FAIL → 打回重做: `cjc-run.py build {pid} {ver} --resume-from=StepN`",
            "> 超过 3 次仍未通过 → 标记为 rejected, 等待人工介入",
            "",
            "---",
            "",
        ]

    content = "\n".join(lines)

    if output_path:
        os.makedirs(os.path.dirname(output_path) if os.path.dirname(output_path) else ".", exist_ok=True)
        with open(output_path, "w") as f:
            f.write(content)

    return content
