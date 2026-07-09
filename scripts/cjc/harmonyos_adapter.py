"""cjc/harmonyos_adapter.py — HarmonyOS 仓颉项目适配器

检测并适配非标准 HarmonyOS 项目结构 (oh-package, hvigor, build-profile)。
将 HOS 项目标准化为 build_in_cangjie 框架可处理的格式。

检测特征:
  - oh-package.json5 存在 (HarmonyOS 包管理)
  - hvigorfile.ts 存在 (HarmonyOS 构建)
  - build-profile.json5 存在 (构建配置)
  - cjpm.toml 在 src/main/cangjie/ 下 (仓颉源码)
"""

import os
import json
import shutil
from typing import Optional, List, Dict, Any


# ─── HOS 项目检测 ────────────────────────────────────────

HOS_MARKERS = ["oh-package.json5", "hvigorfile.ts", "build-profile.json5"]


def is_harmonyos_project(project_path: str) -> bool:
    """检测目录是否为 HarmonyOS 项目"""
    if not os.path.isdir(project_path):
        return False
    for marker in HOS_MARKERS:
        if os.path.exists(os.path.join(project_path, marker)):
            return True
    # 递归检测子目录 (HOS 项目结构可能在子目录中)
    for root, dirs, files in os.walk(project_path):
        for marker in HOS_MARKERS:
            if marker in files:
                return True
    return False


def find_cangjie_src(project_path: str) -> Optional[str]:
    """在 HarmonyOS 项目中查找仓颉源码目录 (src/main/cangjie/)"""
    if not os.path.isdir(project_path):
        return None
    cj_dir = os.path.join(project_path, "src", "main", "cangjie")
    if os.path.isdir(cj_dir):
        return cj_dir
    # 在子模块中查找
    for item in os.listdir(project_path):
        sub = os.path.join(project_path, item, "src", "main", "cangjie")
        if os.path.isdir(sub):
            return sub
    return None


def find_cjpm_toml(project_path: str) -> Optional[str]:
    """在 HarmonyOS 项目或子模块中查找 cjpm.toml"""
    cj_dir = find_cangjie_src(project_path)
    if cj_dir:
        cjpm = os.path.join(cj_dir, "cjpm.toml")
        if os.path.exists(cjpm):
            return cjpm
    # 直接搜索
    for root, dirs, files in os.walk(project_path):
        if "cjpm.toml" in files:
            return os.path.join(root, "cjpm.toml")
    return None


def get_project_metadata(project_path: str) -> dict:
    """提取 HarmonyOS 项目元信息"""
    is_hos = is_harmonyos_project(project_path)
    meta = {
        "type": "harmonyos" if is_hos else "none",
        "is_harmonyos": is_hos,
        "oh_package": {},
        "modules": [],
        "cangjie_src": None,
        "cjpm_toml": None,
    }
    if not is_hos:
        return meta
    # 读取 oh-package.json5
    for root, dirs, files in os.walk(project_path):
        if "oh-package.json5" in files:
            try:
                pkg_path = os.path.join(root, "oh-package.json5")
                with open(pkg_path) as f:
                    content = f.read()
                # json5 兼容: 移除注释和尾部逗号
                import re
                content = re.sub(r'//.*', '', content)
                content = re.sub(r',\s*}', '}', content)
                content = re.sub(r',\s*]', ']', content)
                pkg = json.loads(content)
                mod_name = pkg.get("name", os.path.basename(root))
                meta["modules"].append({
                    "name": mod_name,
                    "path": root,
                    "version": pkg.get("version", "unknown"),
                })
                if not meta["oh_package"]:
                    meta["oh_package"] = pkg
            except Exception:
                pass
    # 查找仓颉源码
    cj_src = find_cangjie_src(project_path)
    if cj_src:
        meta["cangjie_src"] = cj_src
    cjpm = find_cjpm_toml(project_path)
    if cjpm:
        meta["cjpm_toml"] = cjpm
    return meta


# ─── 自动注入注册 ──────────────────────────────────────────

def auto_adapt(ver_path: str, project_id: str, version: str, manifest: dict, save_manifest=None) -> dict:
    """自动检测 HarmonyOS 项目结构并写入 manifest（自动注入注册）

    对 adapt() 的封装——将适配结果持久化到版本 manifest 中，注入:
      - build_config.src_dir     → 仓颉源码目录
      - build_config.project_type → "harmonyos"
      - harmonyos_config         → 模块列表、警告等适配元信息

    Args:
        ver_path: 版本目录路径
        project_id: 项目标识
        version:  版本号
        manifest: 版本 manifest dict（就地更新）
        save_manifest: manifest 持久化回调 fn(path, data)，为 None 时跳过写文件

    Returns:
        dict: adapt() 的完整返回结果（含 adapted / src_dir / modules / warnings）
    """
    result = adapt(ver_path, project_id, version)
    if not result["adapted"]:
        return result

    # 写入 manifest：build_config 部分
    if "build_config" not in manifest:
        manifest["build_config"] = {}
    manifest["build_config"]["src_dir"] = result["src_dir"]
    manifest["build_config"]["project_type"] = result["project_type"]

    # 写入 manifest：harmonyos_config 部分
    manifest["harmonyos_config"] = {
        "adapted": True,
        "modules": result["modules"],
        "warnings": result["warnings"],
        "src_dir": result["src_dir"],
    }

    # 持久化 manifest（若提供回调）
    if save_manifest is not None:
        manifest_path = os.path.join(ver_path, "manifest.yaml")
        save_manifest(manifest_path, manifest)

    return result


# ─── 适配器入口 ──────────────────────────────────────────

def adapt(ver_path: str, project_id: str, version: str) -> dict:
    """适配 HarmonyOS 项目为标准化结构

    Returns:
        dict: {"adapted": bool, "src_dir": str, "manifest_updates": dict, "warnings": list}
    """
    meta = get_project_metadata(ver_path)
    warnings = []

    if not meta["modules"]:
        warnings.append("未找到 oh-package.json5, 可能不是 HarmonyOS 项目")

    # 确定仓颉源码目录作为构建入口
    src_dir = ver_path
    if meta["cangjie_src"]:
        src_dir = meta["cangjie_src"]
    elif meta["cjpm_toml"]:
        src_dir = os.path.dirname(meta["cjpm_toml"])

    # 构建适配后的 manifest 更新
    module_list = []
    for mod in meta["modules"]:
        # 查找该模块下的 .cj 文件
        cj_files = []
        for root, dirs, files in os.walk(mod["path"]):
            for f in files:
                if f.endswith(".cj"):
                    cj_files.append(os.path.relpath(os.path.join(root, f), ver_path))
        module_list.append({
            "name": mod["name"],
            "type": "harmonyos",
            "src": cj_files,
            "version": mod["version"],
        })

    return {
        "adapted": len(meta["modules"]) > 0,
        "src_dir": src_dir,
        "project_type": "harmonyos",
        "modules": module_list,
        "warnings": warnings,
        "meta": meta,
    }


# ─── CLI 适配命令 ────────────────────────────────────────

def cmd_adapt_harmonyos(args: List[str]) -> None:
    """CLI 入口: cjc-run.py adapt-hos <project_path>"""
    if not args:
        print("用法: cjc-run.py adapt-hos <project_path>")
        return
    path = args[0]
    if not os.path.exists(path):
        print(f"❌ 路径不存在: {path}")
        return
    result = adapt(path, os.path.basename(path), "latest")
    if result["adapted"]:
        print(f"✅ HarmonyOS 项目适配完成")
        print(f"   类型: {result['project_type']}")
        print(f"   模块数: {len(result['modules'])}")
        print(f"   仓颉源码: {result['src_dir']}")
        for w in result["warnings"]:
            print(f"   ⚠️  {w}")
    else:
        print(f"❌ 未能适配: 未检测到 HarmonyOS 项目特征")
        for w in result["warnings"]:
            print(f"   ⚠️  {w}")
