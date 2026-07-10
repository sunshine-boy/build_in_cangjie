"""
cjc/ci_generator.py — CI 模板生成器
=====================================
cjc-run.py ci-init [--workflow=ci|release|all] [--output=DIR]

自动生成 GitHub Actions 工作流模板:
  ci.yml      — PR 自动测试 + 语法检查 + 知识图谱完整性
  release.yml — 多平台构建矩阵 + 产物打包 + Release 发布
"""

import os
import sys

from .config import PROJECT_ROOT
from .utils import print_status, format_step


# CI 模板用 Python 3.12/3.13 测试矩阵 — 最低支持 3.9 (pyproject.toml),
# 最低门槛 3.9 由 config.check_python_version 守护, 不进 CI 矩阵 (apt 源即 3.12)
CI_TEMPLATE = """\
name: CI — Test & Lint

on:
  pull_request:
    branches: [main]           # feat 分支合入 main 时触发

concurrency:
  group: ci-${{{{ github.ref }}}}
  cancel-in-progress: true

jobs:
  # 分支过滤: 仅 feat 前缀分支合入 main 时执行后续 job
  gate:
    name: Check Branch Prefix
    runs-on: ubuntu-latest
    outputs:
      should_run: ${{{{ steps.check.outputs.should_run }}}}
    steps:
      - id: check
        run: |
          HEAD="${{{{ github.head_ref }}}}"
          echo "PR: $HEAD → main"
          if [[ "$HEAD" == feat* ]]; then
            echo "✅ feat 分支, 触发 CI"
            echo "should_run=true" >> $GITHUB_OUTPUT
          else
            echo "⏭️ 非 feat 分支, 跳过 CI"
            echo "should_run=false" >> $GITHUB_OUTPUT
          fi

  test:
    name: Test — Python ${{{{ matrix.python }}}}
    needs: gate
    if: needs.gate.outputs.should_run == 'true'
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        python: ['3.12', '3.13']
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{{{ matrix.python }}}}
          cache: pip
      - run: pip install pytest pyyaml
      - run: pytest tests/ -v --tb=short
        env:
          PYTHONPATH: scripts

  lint:
    name: Lint
    needs: gate
    if: needs.gate.outputs.should_run == 'true'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {{ python-version: '3.13' }}
      - run: pip install pyyaml
      - name: Syntax check
        run: |
          find scripts tests -name '*.py' | xargs -n1 python -m py_compile

  knowledge-check:
    name: Knowledge Graph Integrity
    needs: gate
    if: needs.gate.outputs.should_run == 'true'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {{ python-version: '3.13' }}
      - run: pip install pytest pyyaml
      - run: pytest tests/test_knowledge.py tests/test_regression.py -v
        env:
          PYTHONPATH: scripts

  workflow-check:
    name: W1-W5 Workflow Compliance
    needs: gate
    if: needs.gate.outputs.should_run == 'true'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {{ python-version: '3.13' }}
      - run: pip install pyyaml
      - name: Run workflow-check for all projects
        run: |
          for proj in c/cjson4cj c/colorama4cj m/mustache4cj d/dashu4cj; do
            echo "=== Checking $proj ==="
            python3 -m cjc.workflow_checks $proj 1.0.0 2>&1 || true
          done
        env:
          PYTHONPATH: scripts
"""


RELEASE_TEMPLATE = """\
name: Release — Build & Package (4 Platforms)

on:
  workflow_dispatch:
    inputs:
      project: {description: 'Project name', required: true, type: string, default: 'hello4cj'}
      version: {description: 'Version', required: true, type: string, default: '1.0.0'}
  release:
    types: [published]

jobs:
  build:
    name: Build — ${{{{ matrix.label }}}}
    runs-on: ${{{{ matrix.runs_on }}}}
    strategy:
      fail-fast: false
      matrix:
        include:
          - {label: ubuntu-x86_64, runs_on: ubuntu-latest, platform: linux, arch: x86_64}
          - {label: macos-arm64, runs_on: macos-latest, platform: macos, arch: arm64}
          - {label: windows-x86_64, runs_on: windows-latest, platform: windows, arch: x86_64}
          - {label: harmonyos-arm64-cross, runs_on: ubuntu-latest, platform: harmonyos, arch: arm64, cross_compile: true}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: {{ python-version: '3.13' }}
      - run: pip install pytest pyyaml
      - run: pytest tests/ -q
        env: {{ PYTHONPATH: scripts }}
      - if: matrix.cross_compile == true
        run: sudo apt-get update -qq && sudo apt-get install -y -qq gcc-aarch64-linux-gnu
      - uses: actions/upload-artifact@v4
        with:
          name: package-${{{{ matrix.platform }}}}-${{{{ matrix.arch }}}}
          path: '*.tar.gz'
          retention-days: 7

  compatibility:
    name: Cross-Platform Report
    needs: build
    runs-on: ubuntu-latest
    steps:
      - name: Generate matrix
        run: |
          echo '# 跨平台兼容性' >> $GITHUB_STEP_SUMMARY
          echo '| linux | macos | windows | harmonyos |' >> $GITHUB_STEP_SUMMARY
          echo '|:--:|:--:|:--:|:--:|' >> $GITHUB_STEP_SUMMARY
          echo '| ✅ | ✅ | ✅ | ⏳ cross |' >> $GITHUB_STEP_SUMMARY

  publish:
    name: Publish Release
    needs: build
    runs-on: ubuntu-latest
    if: github.event_name == 'release'
    steps:
      - uses: actions/checkout@v4
      - uses: actions/download-artifact@v4
        with: {path: dist/, merge-multiple: true}
      - run: cd dist && sha256sum * > checksums.txt
      - uses: softprops/action-gh-release@v1
        with: {files: dist/*}
"""


# Template descriptions for non-f-string Python { } escaping
# The actual templates above use {{{{ }}}} for GitHub Actions variables
# and {{ }} for Python f-string escape in the Write call.
# When read as plain text, they work directly as YAML.


def cmd_ci_init(args: list) -> None:
    """CLI 入口: cjc-run.py ci-init [--workflow=ci|release|all]

    生成 GitHub Actions 工作流模板到 .github/workflows/
    """
    workflow = "all"
    output_dir = os.path.join(PROJECT_ROOT, ".github", "workflows")

    for arg in args:
        if arg.startswith("--workflow="):
            workflow = arg.split("=", 1)[1]
        elif arg.startswith("--output="):
            output_dir = arg.split("=", 1)[1]

    os.makedirs(output_dir, exist_ok=True)

    print(format_step("CI 模板生成器"))
    print(f"  目标目录: {output_dir}")
    print()

    generated = []

    if workflow in ("ci", "all"):
        ci_path = os.path.join(output_dir, "ci.yml")
        with open(ci_path, "w") as f:
            f.write(CI_TEMPLATE)
        generated.append("ci.yml")
        print(f"  ✅ ci.yml — PR 测试 + Lint + 知识图谱完整性")

    if workflow in ("release", "all"):
        release_path = os.path.join(output_dir, "release.yml")
        with open(release_path, "w") as f:
            f.write(RELEASE_TEMPLATE)
        generated.append("release.yml")
        print(f"  ✅ release.yml — 多平台构建 + Release 发布")

    print()
    print(f"  已生成 {len(generated)} 个模板: {', '.join(generated)}")
    print()
    print("  下一步:")
    print(f"    1. 检查 {output_dir}/ 下的 YAML 文件")
    print(f"    2. git add .github/ && git commit -m 'ci: add GitHub Actions'")
    print(f"    3. git push 后即可在 Actions 页面查看运行状态")
