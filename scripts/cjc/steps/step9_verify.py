"""Step 9: 文档生成 + 部署验证"""

import os
import tempfile
import tarfile

from ..driver import step
from ..utils import print_status
from ..security import _safe_extractall
from ..auto_learn import record_step_error


@step("Step9")
def _step9_verify(ctx):
    """Step 9: 文档生成 + 部署验证

    在部署验证前自动从仓颉源码生成 doc/design.md 和 doc/feature_api.md。
    如已有手动编写的文档则不会覆盖。
    """
    # ─── 9a. 自动生成项目文档 ──────────────────────────
    ver_path = ctx["ver_path"]
    doc_dir = os.path.join(ver_path, "doc")
    design_path = os.path.join(doc_dir, "design.md")
    api_path = os.path.join(doc_dir, "feature_api.md")
    design_exists = os.path.exists(design_path)
    api_exists = os.path.exists(api_path)

    if not design_exists or not api_exists:
        print_status("自动生成项目文档...", "STEP")
        try:
            from ..docgen import run_docgen_step
            result = run_docgen_step(ctx)
            if result.get("success"):
                generated = []
                if not design_exists:
                    generated.append("design.md")
                if not api_exists:
                    generated.append("feature_api.md")
                if generated:
                    print_status(f"已生成: {', '.join(generated)}", "OK")
                print_status(f"已解析 {result['files_parsed']} 个 .cj 文件", "OK")
            else:
                for e in result.get("errors", []):
                    print_status(f"文档生成跳过: {e}", "INFO")
        except Exception as e:
            print_status(f"文档生成失败 (非阻塞): {e}", "WARN")
            record_step_error("Step9", f"文档生成: {e}", ctx["project_id"], ctx["version"])
    else:
        print_status("项目文档已存在，跳过自动生成", "INFO")

    # ─── 9b. 部署验证 ──────────────────────────────────
    print_status("部署验证...", "STEP")
    packaging_dir = os.path.join(ver_path, "packaging")

    if not os.path.exists(packaging_dir):
        print_status("未找到打包目录", "WARN")
        return

    archives = [f for f in os.listdir(packaging_dir) if f.endswith(".tar.gz")]
    if not archives:
        print_status("未找到打包产物，请检查 Step 8", "WARN")
        return

    tarball = os.path.join(packaging_dir, archives[0])
    print_status(f"打包产物: {archives[0]} ({os.path.getsize(tarball):,} bytes)", "INFO")

    # 解压验证
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            with tarfile.open(tarball, 'r:gz') as tar:
                _safe_extractall(tar, tmpdir)
            extracted = os.listdir(tmpdir)
            print_status(f"解压成功: {len(extracted)} 个文件/目录", "OK")
            for root, dirs, files in os.walk(tmpdir):
                for f in files:
                    if f.endswith(('.dylib', '.so', '.dll')):
                        continue
                    fpath = os.path.join(root, f)
                    if os.access(fpath, os.X_OK) and not os.path.islink(fpath):
                        print_status(f"可执行文件: {f}", "INFO")
    except (OSError, ValueError) as e:
        print_status(f"解压验证失败: {e}", "WARN")
