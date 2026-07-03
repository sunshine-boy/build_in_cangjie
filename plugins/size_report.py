"""
plugins/size_report.py — 构建后项目文件大小统计

统计:
  1. 源码文件数 (.cj / .toml / .cangjie / .h)
  2. 总代码行数
  3. 产物大小 (target/ 目录)
  4. 清单文件大小

使用 @step 装饰器自动注册到管线。
"""

import os
from cjc.driver import step
from cjc.utils import print_status


def _count_lines_and_size(directory, extensions):
    """统计目录下指定扩展名的行数和大小"""
    lines = 0
    size = 0
    files = 0
    for root, dirs, filenames in os.walk(directory):
        dirs[:] = [d for d in dirs if not d.startswith(".")]
        for f in filenames:
            if any(f.endswith(ext) for ext in extensions):
                fp = os.path.join(root, f)
                try:
                    size += os.path.getsize(fp)
                    with open(fp, "rb") as fh:
                        lines += sum(1 for _ in fh)
                    files += 1
                except Exception:
                    pass
    return files, lines, size


def _format_size(size_bytes):
    """格式化文件大小"""
    if size_bytes < 1024:
        return f"{size_bytes}B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f}KB"
    else:
        return f"{size_bytes / 1024 / 1024:.1f}MB"


@step("Plugin: size_report")
def size_report_step(ctx):
    """构建收尾时报告项目规模统计"""
    src_dir = ctx.get("src_dir", "")
    if not src_dir or not os.path.isdir(src_dir):
        print_status("插件: size_report — 无源码目录, 跳过", "INFO")
        return True

    project_id = ctx.get("project_id", "?")
    print_status(f"插件: 文件统计 — {project_id}", "STEP")

    # 源码统计
    src_exts = (".cj", ".cangjie", ".h", ".c")
    src_files, src_lines, src_size = _count_lines_and_size(src_dir, src_exts)

    # 配置统计
    cfg_files, cfg_lines, cfg_size = _count_lines_and_size(src_dir, (".toml",))

    # 产物统计
    target_dir = os.path.join(src_dir, "target")
    tgt_files = tgt_size = 0
    if os.path.isdir(target_dir):
        _, _, tgt_size = _count_lines_and_size(target_dir, tuple())
        tgt_files = sum(1 for _ in os.listdir(target_dir)
                       if not _.startswith("."))

    print(f"    源码: {src_files} 文件 / {src_lines} 行 / {_format_size(src_size)}")
    if cfg_files:
        print(f"    配置: {cfg_files} 文件 / {_format_size(cfg_size)}")
    if tgt_files:
        print(f"    产物: {tgt_files} 文件 / {_format_size(tgt_size)}")

    print_status(f"总计: {_format_size(src_size + cfg_size + tgt_size)}", "OK")

    # 写入 manifest
    manifest = ctx.get("manifest", {})
    manifest.setdefault("build_config", {})["stats"] = {
        "source_files": src_files,
        "source_lines": src_lines,
        "source_size": src_size,
        "target_size": tgt_size,
    }
    return True
