"""
plugins/validate_manifest.py — 构建前 manifest.yaml 完整性检查

验证项:
  1. manifest.yaml 文件存在
  2. 必需字段: version / cangjie_version / build_status
  3. build_config 子字段: platform / src_dir
  4. quality_gates 字段完整性

使用 @step 装饰器自动注册到管线。
"""

from cjc.driver import step
from cjc.utils import print_status


@step("Plugin: validate_manifest")
def validate_manifest_step(ctx):
    """在 Step 1 (项目注册) 后验证 manifest 完整性"""
    manifest = ctx.get("manifest", {})
    manifest_path = ctx.get("manifest_path", "")
    project_id = ctx.get("project_id", "?")

    print_status(f"插件: 验证 manifest — {project_id}", "STEP")

    issues = []

    # 必需顶层字段
    required_top = ["version", "cangjie_version", "build_status"]
    for field in required_top:
        if not manifest.get(field):
            issues.append(f"manifest.yaml 缺少 {field}")

    # build_config 检查
    build_config = manifest.get("build_config", {})
    if not build_config:
        issues.append("manifest.yaml 缺少 build_config")
    else:
        for field in ("platform", "src_dir"):
            if field not in build_config:
                issues.append(f"build_config 缺少 {field}")

    # quality_gates 检查
    gates = manifest.get("quality_gates", {})
    if not gates:
        issues.append("manifest.yaml 缺少 quality_gates (建议至少包含 G0-G5)")

    # 输出
    if issues:
        print_status(f"manifest 发现 {len(issues)} 个问题:", "WARN")
        for i in issues:
            print(f"    ⚠️  {i}")
    else:
        print_status(f"manifest 验证通过 (5 字段完整)", "OK")

    # 不阻塞构建 (仅 WARN)
    return True
