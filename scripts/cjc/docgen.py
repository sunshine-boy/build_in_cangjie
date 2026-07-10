"""cjc/docgen.py — 仓颉项目文档自动生成 (编排入口)

拆解后职责:
  - generate_docs: 一站式生成入口
  - run_docgen_step / cmd_docgen: CLI 集成
  - re-export from docgen_parse.py, docgen_render.py

拆出:
  - docgen_parse.py: scan_cj_files / parse_cj_file / 辅助函数
  - docgen_render.py: generate_feature_api / generate_design_doc / 辅助函数
"""

import os
from typing import Optional, List, Dict, Any

from .config import ARCHIVES_DIR, BUILD_STEPS
from .io_helpers import save_text, load_yaml
from .utils import print_status, format_step, timestamp
from .registry import _resolve_project_path

# ─── 从子模块导入 ─────────────────────────────────────────
from .docgen_parse import (
    scan_cj_files,
    parse_cj_file,
    _count_lines,
    _CJ_KEYWORDS,
)

from .docgen_render import (
    generate_feature_api,
    generate_design_doc,
)


# ════════════════════════════════════════════════════════════
#  常量
# ════════════════════════════════════════════════════════════

_DOC_DIR = "doc"
_DESIGN_FILE = "design.md"
_FEATURE_API_FILE = "feature_api.md"


# ════════════════════════════════════════════════════════════
#  一站式生成
# ════════════════════════════════════════════════════════════

def generate_docs(
    project_id: str,
    version: str,
    ver_path: str,
    src_dir: Optional[str] = None,
) -> dict:
    """为项目生成 doc/design.md 和 doc/feature_api.md

    Args:
        project_id: 项目标识
        version: 版本号
        ver_path: 版本目录路径
        src_dir: 源码目录路径（默认从 manifest 读取）

    Returns:
        {"success": bool, "feature_api": str, "design_doc": str,
         "files_parsed": int, "errors": list[str]}
    """
    project_name = project_id.split("/")[-1]
    errors = []

    # 读取 manifest
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    manifest = {}
    if os.path.exists(manifest_path):
        manifest = load_yaml(manifest_path)

    # 确定 src_dir
    if not src_dir:
        src_dir = manifest.get("build_config", {}).get("src_dir") or ver_path
    if src_dir and not os.path.isabs(src_dir):
        src_dir = os.path.join(os.path.dirname(ARCHIVES_DIR), src_dir)

    # 扫描 .cj 文件
    if not src_dir or not os.path.isdir(src_dir):
        for candidate in [
            os.path.join(ver_path, "src"),
            os.path.join(ver_path, "src", "main", "cangjie"),
            ver_path,
        ]:
            if os.path.isdir(candidate):
                src_dir = candidate
                break
        else:
            errors.append(f"源码目录不存在: {src_dir}")

    cj_files = scan_cj_files(src_dir)
    if not cj_files:
        errors.append(f"未找到 .cj 文件: {src_dir}")
        return {
            "success": False, "feature_api": "", "design_doc": "",
            "files_parsed": 0, "errors": errors,
        }

    # 解析所有 .cj 文件
    parsed_files = {}
    for cf in cj_files:
        rel = cf["rel_path"].replace("\\", "/")
        try:
            pf = parse_cj_file(cf["path"])
            parsed_files[rel] = pf
        except Exception as e:
            errors.append(f"解析失败 {cf['rel_path']}: {e}")

    # 生成 doc/feature_api.md
    feature_api = generate_feature_api(
        project_name, src_dir, parsed_files, version=version,
    )

    # 生成 doc/design.md
    design_doc = generate_design_doc(
        project_name, src_dir, parsed_files, cj_files,
        manifest=manifest, version=version,
    )

    # 写入文件
    doc_dir = os.path.join(ver_path, _DOC_DIR)
    os.makedirs(doc_dir, exist_ok=True)

    api_path = os.path.join(doc_dir, _FEATURE_API_FILE)
    design_path = os.path.join(doc_dir, _DESIGN_FILE)

    save_text(api_path, feature_api)
    save_text(design_path, design_doc)

    return {
        "success": True,
        "feature_api": feature_api,
        "design_doc": design_doc,
        "feature_api_path": api_path,
        "design_doc_path": design_path,
        "files_parsed": len(parsed_files),
        "errors": errors,
    }


def run_docgen_step(ctx: dict) -> dict:
    """构建步骤回调 — 紧跟 Step8 后自动生成文档"""
    project_id = ctx.get("project_id", "")
    version = ctx.get("version", "")
    ver_path = ctx.get("ver_path", "")
    src_dir = ctx.get("src_dir", None)
    if not project_id or not ver_path:
        return {"success": False, "errors": ["缺少 project_id 或 ver_path"], "files_parsed": 0}
    print_status("自动生成项目文档...", "STEP")
    result = generate_docs(project_id, version, ver_path, src_dir=src_dir)
    if result["success"]:
        print_status(
            f"文档已生成: {result['files_parsed']} 文件解析, "
            f"{len(result.get('errors', []))} 个错误", "OK")
    else:
        print_status(f"文档生成失败: {result.get('errors', ['未知错误'])[0]}", "ERROR")
    return result


def cmd_docgen(args: list) -> None:
    """CLI: cjc-run.py docgen <project_id> [version]"""
    print(format_step("自动生成项目文档"))
    if len(args) < 1:
        print("用法: cjc-run.py docgen <project_id> [version]")
        return
    project_id = args[0]
    version = args[1] if len(args) > 1 else ""
    resolved = _resolve_project_path(project_id)
    if not resolved or not os.path.isdir(resolved):
        print_status(f"项目未注册或路径不存在: {project_id}", "ERROR")
        return
    # resolved 是项目根目录，查找最新版本
    versions = sorted([d for d in os.listdir(resolved) if os.path.isdir(os.path.join(resolved, d))
                       and not d.startswith(".")], reverse=True)
    if not versions:
        print_status(f"项目 {project_id} 无版本目录", "ERROR")
        return
    ver_name = version if version else versions[0]
    ver_path = os.path.join(resolved, ver_name)
    manifest = {}
    manifest_path = os.path.join(ver_path, "manifest.yaml")
    if os.path.exists(manifest_path):
        manifest = load_yaml(manifest_path)
    if not version:
        version = manifest.get("version", ver_name)
    result = generate_docs(project_id, version, ver_path)
    if result["success"]:
        print_status(f"✅ 文档生成完成 ({result['files_parsed']} 文件)", "OK")
        if result.get("feature_api_path"):
            print(f"   接口说明: {result['feature_api_path']}")
        if result.get("design_doc_path"):
            print(f"   设计文档: {result['design_doc_path']}")
    else:
        print_status(f"❌ 文档生成失败: {'; '.join(result.get('errors', []))}", "ERROR")