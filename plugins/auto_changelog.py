"""
plugins/auto_changelog.py — 收尾时自动生成 CHANGELOG 条目

生成内容:
  1. 时间戳 + 项目 + 版本
  2. 构建状态 (success/failed)
  3. 质量门禁通过情况
  4. 构建耗时

输出: archives/{project}/{version}/CHANGELOG.md
"""

import os
from datetime import datetime
from cjc.driver import step
from cjc.utils import print_status, timestamp
from cjc.io_helpers import save_text


@step("Plugin: auto_changelog")
def auto_changelog_step(ctx):
    """构建收尾时自动追加 CHANGELOG 条目"""
    project_id = ctx.get("project_id", "unknown")
    version = ctx.get("version", "0.0.0")
    ver_path = ctx.get("ver_path", "")

    print_status(f"插件: CHANGELOG — {project_id} v{version}", "STEP")

    manifest = ctx.get("manifest", {})
    build_status = manifest.get("build_status", "unknown")
    gates = manifest.get("quality_gates", {})
    elapsed = ctx.get("step_durations", {})
    total_sec = sum(elapsed.values()) if elapsed else 0

    # 构建条目
    now = timestamp()
    status_icon = "✅" if build_status == "success" else "❌"
    gate_str = ", ".join(
        f"{g}:{'✅' if v == 'pass' else '⚠️'}"
        for g, v in sorted(gates.items())[:5]
    )

    entry = f"""### {status_icon} {project_id} v{version} — {now[:10]}

- **状态**: {build_status}
- **耗时**: {total_sec:.1f}s
- **门禁**: {gate_str or '—'}
- **步骤**: {len(elapsed)} 步
"""

    # 写入
    changelog_path = os.path.join(ver_path, "CHANGELOG.md") if ver_path else None
    if changelog_path:
        os.makedirs(os.path.dirname(changelog_path), exist_ok=True)
        if os.path.exists(changelog_path):
            existing = open(changelog_path).read()
            entry = entry + "\n---\n\n" + existing
        save_text(changelog_path, entry)
        print_status(f"CHANGELOG: {changelog_path}", "OK")

    return True
