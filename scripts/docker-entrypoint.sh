#!/usr/bin/env bash
# ============================================================
#  Docker entrypoint — build_in_cangjie 容器入口
# ============================================================
set -euo pipefail

echo "══════════════════════════════════════════════════════"
echo "  build_in_cangjie — 仓颉编译智能工作站"
echo "  容器版本: ${CANGJIE_VERSION:-1.0.5 LTS}"
echo "══════════════════════════════════════════════════════"
echo ""

check_env() {
    echo "──────────────────────────────────────────────────────"
    echo "  [环境检查]"
    echo "──────────────────────────────────────────────────────"

    # Python
    if command -v python3 &>/dev/null; then
        echo "  ✅ Python:   $(python3 --version)"
    else
        echo "  ❌ Python:   未安装"
    fi

    # pytest
    if python3 -c "import pytest" 2>/dev/null; then
        echo "  ✅ pytest:   $(python3 -m pytest --version 2>&1 | head -1)"
    else
        echo "  ⚠️  pytest:  未安装 (pip install pytest)"
    fi

    # Git
    if command -v git &>/dev/null; then
        echo "  ✅ Git:      $(git --version | head -1)"
    else
        echo "  ⚠️  Git:      未安装"
    fi

    # 仓颉 SDK
    if [ -d "${CANGJIE_HOME:-/opt/cangjie}" ] && [ -f "${CANGJIE_HOME:-/opt/cangjie}/bin/cjpm" ]; then
        cjpm_ver=$("${CANGJIE_HOME}/bin/cjpm" --version 2>/dev/null || echo "unknown")
        echo "  ✅ 仓颉 SDK: $cjpm_ver"
        echo "     路径: ${CANGJIE_HOME}"
    else
        echo "  ⚠️  仓颉 SDK: 未检测到"
        echo "     挂载方式: docker run -v /path/to/cangjie-sdk:${CANGJIE_HOME:-/opt/cangjie} ..."
    fi

    echo ""
}

run_tests() {
    echo "──────────────────────────────────────────────────────"
    echo "  [运行测试]"
    echo "──────────────────────────────────────────────────────"
    cd /workspace
    export PYTHONPATH=scripts
    python3 -m pytest tests/ -v --tb=short --color=yes
    echo ""
}

run_build() {
    echo "──────────────────────────────────────────────────────"
    echo "  [构建管线]"
    echo "──────────────────────────────────────────────────────"
    cd /workspace
    python3 cjc-run.py build "${@}"
}

run_shell() {
    echo "──────────────────────────────────────────────────────"
    echo "  [交互 Shell]"
    echo "──────────────────────────────────────────────────────"
    echo "  工作目录: $(pwd)"
    echo "  cjc-run.py --help  查看命令列表"
    echo "  pytest tests/ -q   运行测试"
    echo "──────────────────────────────────────────────────────"
    exec /bin/bash
}

# === 主逻辑 ===
check_env

case "${1:-verify}" in
    verify)
        run_tests
        echo "✅ 环境验证完成"
        ;;
    test)
        run_tests
        ;;
    build)
        shift
        run_build "$@"
        ;;
    shell|bash)
        run_shell
        ;;
    *)
        echo "用法: docker run ... [verify|test|build|shell]"
        echo "  verify  — 检查环境 + 运行测试 (默认)"
        echo "  test    — 仅运行测试"
        echo "  build   — 执行构建管线"
        echo "  shell   — 交互 shell"
        exit 1
        ;;
esac
