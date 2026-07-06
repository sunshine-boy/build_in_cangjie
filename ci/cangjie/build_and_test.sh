#!/usr/bin/env bash
# ============================================================
# ci/cangjie/build_and_test.sh — 仓颉 CI 构建与验证
# ============================================================
# 用法: bash ci/cangjie/build_and_test.sh <项目名> [版本]
#
# 功能:
#   1. 注册项目 (cjc-run.py init)
#   2. 完整构建 (cjc-run.py build)
#   3. 质量门禁 (cjc-run.py verify-build)
#   4. 收尾归档 (cjc-run.py finish)
#   5. 补丁管线 (cjc-run.py refresh-patch --check)
#
# 参考: build_in_harmonyos ci/conan/build_and_test.sh
# ============================================================

set -euo pipefail

CI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CICD_LOG="${CI_DIR}/ci/cangjie/build_and_test.log"

PROJECT="${1:-}"
VERSION="${2:-latest}"

if [ -z "$PROJECT" ]; then
    echo "用法: bash ci/cangjie/build_and_test.sh <项目名> [版本]"
    echo "示例: bash ci/cangjie/build_and_test.sh example/hello-cangjie 1.0.0"
    exit 1
fi

echo "============================================" | tee -a "${CICD_LOG}"
echo " Cangjie CI — 构建与验证" | tee -a "${CICD_LOG}"
echo " 项目: ${PROJECT}" | tee -a "${CICD_LOG}"
echo " 版本: ${VERSION}" | tee -a "${CICD_LOG}"
echo " 时间: $(date '+%Y-%m-%d %H:%M:%S')" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"

# --------------------------------------------------
# G0: Python 测试套件 — 1031 个用例门禁
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[G0] Python 测试套件..." | tee -a "${CICD_LOG}"

cd "${CI_DIR}"
python3 -m pytest tests/ --tb=short -q 2>&1 | tee -a "${CICD_LOG}"
PYTEST_EXIT=$?
if [ ${PYTEST_EXIT} -ne 0 ]; then
    echo "  ❌ Python 测试套件失败 (退出码: ${PYTEST_EXIT})" | tee -a "${CICD_LOG}"
    exit "${PYTEST_EXIT}"
fi
echo "  ✅ Python 测试套件全部通过" | tee -a "${CICD_LOG}"

# --------------------------------------------------
# G0: 预构建检查 — 确认项目注册或注册新项目
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[G0] 预构建检查..." | tee -a "${CICD_LOG}"

REGISTERED=false
ARCHIVE_DIR="${CI_DIR}/archives"
PROJECT_PATH="${ARCHIVE_DIR}/${PROJECT}/${VERSION}"
MANIFEST_PATH="${PROJECT_PATH}/manifest.yaml"

if [ -f "${MANIFEST_PATH}" ]; then
    echo "  ✅ 项目已注册: ${PROJECT} v${VERSION}" | tee -a "${CICD_LOG}"
    REGISTERED=true
else
    echo "  ⚠️  项目未注册，正在注册..." | tee -a "${CICD_LOG}"
    python3 "${CI_DIR}/cjc-run.py" init "${PROJECT}" "${VERSION}" | tee -a "${CICD_LOG}"
    if [ $? -ne 0 ]; then
        echo "  ❌ 项目注册失败" | tee -a "${CICD_LOG}"
        exit 1
    fi
    echo "  ✅ 项目注册成功" | tee -a "${CICD_LOG}"
fi

# --------------------------------------------------
# G1: 构建
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[G1] 开始构建..." | tee -a "${CICD_LOG}"

BUILD_START=$(date +%s)
python3 "${CI_DIR}/cjc-run.py" build "${PROJECT}" "${VERSION}" 2>&1 | tee -a "${CICD_LOG}"
BUILD_EXIT=$?
BUILD_END=$(date +%s)
BUILD_DURATION=$((BUILD_END - BUILD_START))

if [ $BUILD_EXIT -ne 0 ]; then
    echo "  ❌ 构建失败 (退出码: ${BUILD_EXIT}, 耗时: ${BUILD_DURATION}s)" | tee -a "${CICD_LOG}"

    # 尝试匹配错误引擎
    echo "" | tee -a "${CICD_LOG}"
    echo "  ⟳ 正在查询错误知识图谱..." | tee -a "${CICD_LOG}"
    tail -50 "${CICD_LOG}" | python3 "${CI_DIR}/cjc-run.py" engine "" 2>/dev/null || true
    exit "${BUILD_EXIT}"
fi

echo "  ✅ 构建成功 (耗时: ${BUILD_DURATION}s)" | tee -a "${CICD_LOG}"

# --------------------------------------------------
# G2: 质量门禁
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[G2] 质量门禁验证..." | tee -a "${CICD_LOG}"

python3 "${CI_DIR}/cjc-run.py" verify-build "${PROJECT}" 2>&1 | tee -a "${CICD_LOG}"
VERIFY_EXIT=$?

if [ $VERIFY_EXIT -ne 0 ]; then
    echo "  ⚠️  质量门禁未全量通过 (退出码: ${VERIFY_EXIT})" | tee -a "${CICD_LOG}"
    echo "  仍将继续收尾..." | tee -a "${CICD_LOG}"
fi

# --------------------------------------------------
# G3: 补丁管线检查
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[G3] 补丁管线检查..." | tee -a "${CICD_LOG}"

python3 "${CI_DIR}/cjc-run.py" refresh-patch "${PROJECT}" "${VERSION}" --check 2>&1 | tee -a "${CICD_LOG}"

# --------------------------------------------------
# G4: 收尾归档
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[G4] 收尾归档..." | tee -a "${CICD_LOG}"

python3 "${CI_DIR}/cjc-run.py" finish "${PROJECT}" "${VERSION}" success 2>&1 | tee -a "${CICD_LOG}"

echo "" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"
echo " ✅ CI 构建与验证完成" | tee -a "${CICD_LOG}"
echo " 项目: ${PROJECT} v${VERSION}" | tee -a "${CICD_LOG}"
echo " 耗时: ${BUILD_DURATION}s" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"
