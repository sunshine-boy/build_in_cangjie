"""cjc/port_skeleton.py — D2 TPC 移植: 脚手架生成 (拆分阶段2: 自 port.py 拆出)

机械拆分自 port.py L218-307 (generate_scaffold)。
下游 `from .port import generate_scaffold` 经壳 re-export 透传。
依赖 port_codegen 的转换函数 + port_analysis 的 _JAVA_EXT 常量。
"""
import os

from .utils import print_status, format_step
from .io_helpers import load_text, save_text
from .port_codegen import (
    _java_pkg_to_cj_module, _generate_cj_skeleton,
    _generate_cjpm_toml, _generate_g5_mapping,
)
from .port_analysis import _JAVA_EXT


def generate_scaffold(project_id: str, analysis, output_dir=None) -> None:
    """从分析结果生成移植脚手架

    为每个模块生成:
      - 对应的 .cj 文件骨架
      - cjpm.toml (含模块依赖)
      - G5 映射表

    参数:
        project_id: 目标项目 ID (如 example/myjson4cj)
        analysis: analyze_repo() 返回的分析结果
        output_dir: 输出目录 (默认 archives/{project_id}/{version}/src)
    """
    if not analysis or not analysis.get("modules"):
        print_status("无分析数据, 请先运行 port analyze", "ERROR")
        return

    project_name = project_id.split("/")[-1]
    version = "1.0.0"

    # 确定输出目录
    if not output_dir:
        from .registry import _resolve_project_path
        proj_path = _resolve_project_path(project_id)
        ver_path = os.path.join(proj_path, version)
        output_dir = os.path.join(ver_path, "src")
        os.makedirs(ver_path, exist_ok=True)
        for d in ["patches", "packaging", "reports"]:
            os.makedirs(os.path.join(ver_path, d), exist_ok=True)

    os.makedirs(output_dir, exist_ok=True)
    print(format_step(f"生成移植脚手架: {project_id}"))

    cj_files = []
    g5_entries = []

    for module in analysis["modules"]:
        if module.get("is_test"):
            continue  # 测试文件单独处理

        # 模块名: 包名 → Cangjie 模块名
        module_name = _java_pkg_to_cj_module(module["package"], module["name"])
        cj_path = os.path.join(output_dir, *module_name.split("::"))

        # 为每个类生成 .cj 文件
        for java_file in module["files"][:30]:  # 限制每模块最多 30 个类
            class_name = java_file.replace(_JAVA_EXT[0], "").replace(_JAVA_EXT[1], "")
            if not class_name:
                continue

            cj_file = os.path.join(cj_path, f"{class_name}.cj")
            os.makedirs(os.path.dirname(cj_file), exist_ok=True)

            # 分析 Java 源码提取类型信息
            java_content = ""
            java_fp = os.path.join(analysis.get("_clone_dir", ""), module["path"], java_file)
            if os.path.exists(java_fp):
                java_content = load_text(java_fp)

            # 生成 .cj �骨架
            skeleton = _generate_cj_skeleton(class_name, java_content, module, module_name)
            save_text(cj_file, skeleton)
            cj_files.append(cj_file)

            # G5 映射条目
            g5_entries.append({
                "class": class_name,
                "java_file": java_file,
                "java_package": module["package"],
                "cj_module": f"{module_name}::{class_name}",
                "cj_file": os.path.relpath(cj_file, output_dir),
                "status": "scaffold",
            })

    # 生成 cjpm.toml
    cjpm_path = os.path.join(os.path.dirname(output_dir), "cjpm.toml")
    _generate_cjpm_toml(cjpm_path, project_name, analysis)

    # 生成 G5 映射表
    g5_path = os.path.join(os.path.dirname(output_dir), "G5_MAPPING.md")
    _generate_g5_mapping(g5_path, project_name, g5_entries, analysis)

    # P3-17: 生成移植进度追踪清单
    tracker_path = os.path.join(os.path.dirname(output_dir), "PORT_TRACKER.md")
    _generate_port_tracker(tracker_path, project_name, g5_entries)

    print_status(f"已生成 {len(cj_files)} 个 .cj 文件", "OK")
    print_status(f"G5 映射表: {g5_path}", "OK")
    print_status(f"cjpm.toml: {cjpm_path}", "OK")
    print(f"\n  📋 移植进度: 0/{len(g5_entries)} 类已实现 (G5: 0%)")
    print(f"  📊 进度追踪: {tracker_path}")

    return len(cj_files)


def _generate_port_tracker(tracker_path, project_name, g5_entries):
    """P3-17: 生成移植进度追踪清单 (PORT_TRACKER.md)"""
    total = len(g5_entries)
    done = sum(1 for e in g5_entries if e.get("status") == "done")
    pct = (done / total * 100) if total > 0 else 0

    lines = [
        f"# 移植进度追踪: {project_name}",
        "",
        f"**总进度**: {done}/{total} 类已完成 ({pct:.0f}%)",
        "",
        "## 待办清单",
        "",
        "| 状态 | 类名 | Java 源文件 | Cangjie 模块 | Cangjie 文件 |",
        "|------|------|-------------|--------------|--------------|",
    ]
    for e in g5_entries:
        status_icon = "✅" if e.get("status") == "done" else "⬜"
        lines.append(
            f"| {status_icon} | {e['class']} | {e['java_file']} "
            f"| {e['cj_module']} | {e['cj_file']} |"
        )

    lines.extend([
        "",
        "---",
        "## 使用说明",
        "",
        "- ✅ = 已完成 (status: done)",
        "- ⬜ = 待移植 (status: scaffold)",
        f"- 通过 `cjc-run.py verify-build {project_name}` 自动检查进度",
        "- 手动更新: 修改 G5_MAPPING.md 中对应条目的 status 字段",
    ])

    save_text(tracker_path, "\n".join(lines))
    print_status(f"进度追踪: {tracker_path}", "OK")
