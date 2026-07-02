#!/usr/bin/env bash
# ============================================================
# ci/cangjie/setup.sh — 仓颉 CI 环境初始化
# ============================================================
# 用法: bash ci/cangjie/setup.sh
#
# 功能:
#   1. 检查仓颉工具链可用性 (cjc, cjpm, cjfmt, cjlint, cjcov)
#   2. 检查 Python 3.12+
#   3. 创建 CI 工作目录
#   4. 输出环境摘要
#
# 参考: build_in_harmonyos ci/conan/setup.sh
# ============================================================

set -euo pipefail

CI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CICD_LOG="${CI_DIR}/ci/cangjie/setup.log"

mkdir -p "$(dirname "${CICD_LOG}")"

echo "============================================" | tee -a "${CICD_LOG}"
echo " Cangjie CI — 环境初始化" | tee -a "${CICD_LOG}"
echo " 时间: $(date '+%Y-%m-%d %H:%M:%S')" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"

# --------------------------------------------------
# 1. 检查仓颉工具链
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[1/4] 检查仓颉工具链..." | tee -a "${CICD_LOG}"

TOOLS=("cjc" "cjpm" "cjfmt" "cjlint" "cjcov")
MISSING=()

for tool in "${TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        version=$("$tool" --version 2>/dev/null | head -1 || echo "unknown")
        echo "  ✅ ${tool}: ${version}" | tee -a "${CICD_LOG}"
    else
        echo "  ❌ ${tool}: 未找到" | tee -a "${CICD_LOG}"
        MISSING+=("$tool")
    fi
done

if [ ${#MISSING[@]} -gt 0 ]; then
    echo "" | tee -a "${CICD_LOG}"
    echo "❌ 缺失工具: ${MISSING[*]}" | tee -a "${CICD_LOG}"
    echo "   请安装仓颉编译器工具链: https://cangjie-lang.cn/download/" | tee -a "${CICD_LOG}"
    exit 1
fi

# --------------------------------------------------
# 2. 检查 Python 环境
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[2/4] 检查 Python 环境..." | tee -a "${CICD_LOG}"

if command -v python3 &>/dev/null; then
    py_ver=$(python3 --version 2>&1)
    echo "  ✅ ${py_ver}" | tee -a "${CICD_LOG}"

    # 检查 Python 版本 >= 3.12
    py_major=$(python3 -c "import sys; print(sys.version_info.major)")
    py_minor=$(python3 -c "import sys; print(sys.version_info.minor)")
    if [ "$py_major" -lt 3 ] || { [ "$py_major" -eq 3 ] && [ "$py_minor" -lt 12 ]; }; then
        echo "  ⚠️  需要 Python >= 3.12，当前为 ${py_major}.${py_minor}" | tee -a "${CICD_LOG}"
    fi
else
    echo "  ❌ python3: 未找到" | tee -a "${CICD_LOG}"
    exit 1
fi

# --------------------------------------------------
# 3. 检查 CI 依赖工具
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[3/4] 检查 CI 依赖工具..." | tee -a "${CICD_LOG}"

CI_TOOLS=("git" "tar" "gzip")
for tool in "${CI_TOOLS[@]}"; do
    if command -v "$tool" &>/dev/null; then
        echo "  ✅ ${tool}: 可用" | tee -a "${CICD_LOG}"
    else
        echo "  ⚠️  ${tool}: 未找到（部分功能可能受限）" | tee -a "${CICD_LOG}"
    fi
done

# --------------------------------------------------
# 4. 创建 CI 工作目录
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[4/4] 创建 CI 工作目录..." | tee -a "${CICD_LOG}"

CI_WORK_DIR="${CI_DIR}/ci/cangjie/workdir"
mkdir -p "${CI_WORK_DIR}"
echo "  ✅ 工作目录: ${CI_WORK_DIR}" | tee -a "${CICD_LOG}"

# --------------------------------------------------
# 输出环境摘要
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"
echo " 环境初始化完成" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"

# 输出 JSON 格式的环境摘要
python3 -c "
import json, os
tools = {}
for t in ['cjc', 'cjpm', 'cjfmt', 'cjlint', 'cjcov']:
    try:
        v = os.popen(f'{t} --version 2>/dev/null').read().strip().split(chr(10))[0]
        tools[t] = v
    except:
        tools[t] = 'not found'
summary = {
    'status': 'ready',
    'tools': tools,
    'python': os.popen('python3 --version 2>/dev/null').read().strip(),
    'work_dir': '${CI_WORK_DIR}',
    'timestamp': '$(date -u +%Y-%m-%dT%H:%M:%SZ)',
}
with open('${CI_WORK_DIR}/env.json', 'w') as f:
    json.dump(summary, f, indent=2)
print(f'  ✅ 环境摘要: ${CI_WORK_DIR}/env.json')
"
