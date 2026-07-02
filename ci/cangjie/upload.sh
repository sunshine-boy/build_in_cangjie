#!/usr/bin/env bash
# ============================================================
# ci/cangjie/upload.sh — 构建产物上传
# ============================================================
# 用法: bash ci/cangjie/upload.sh <项目名> <版本>
#
# 功能:
#   将构建产物打包并上传到制品仓库
#   （当前为占位实现，实际需配置制品仓库地址）
#
# 参考: build_in_harmonyos ci/conan/upload.sh
# ============================================================

set -euo pipefail

CI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CICD_LOG="${CI_DIR}/ci/cangjie/upload.log"

PROJECT="${1:-}"
VERSION="${2:-}"

if [ -z "$PROJECT" ] || [ -z "$VERSION" ]; then
    echo "用法: bash ci/cangjie/upload.sh <项目名> <版本>"
    exit 1
fi

echo "============================================" | tee -a "${CICD_LOG}"
echo " Cangjie CI — 产物上传" | tee -a "${CICD_LOG}"
echo " 项目: ${PROJECT} v${VERSION}" | tee -a "${CICD_LOG}"
echo " 时间: $(date '+%Y-%m-%d %H:%M:%S')" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"

# --------------------------------------------------
# 1. 确认构建产物存在
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[1/3] 检查构建产物..." | tee -a "${CICD_LOG}"

ARCHIVE_PATH="${CI_DIR}/archives/${PROJECT}/${VERSION}"
if [ ! -d "${ARCHIVE_PATH}" ]; then
    echo "  ❌ 未找到构建产物: ${ARCHIVE_PATH}" | tee -a "${CICD_LOG}"
    exit 1
fi

# 确认 manifest 存在
MANIFEST="${ARCHIVE_PATH}/manifest.yaml"
if [ ! -f "${MANIFEST}" ]; then
    echo "  ❌ 未找到 manifest.yaml" | tee -a "${CICD_LOG}"
    exit 1
fi

echo "  ✅ 构建产物目录: ${ARCHIVE_PATH}" | tee -a "${CICD_LOG}"

# --------------------------------------------------
# 2. 打包产物
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[2/3] 打包产物..." | tee -a "${CICD_LOG}"

SAFE_NAME=$(echo "${PROJECT}" | tr '/' '_')
PACKAGE_NAME="${SAFE_NAME}-${VERSION}"
PACKAGE_FILE="${CI_DIR}/ci/cangjie/workdir/${PACKAGE_NAME}.tar.gz"

tar czf "${PACKAGE_FILE}" \
    -C "${CI_DIR}/archives" \
    "${PROJECT}/${VERSION}/manifest.yaml" \
    "${PROJECT}/${VERSION}/reports" \
    "${PROJECT}/${VERSION}/patches" \
    2>/dev/null || {
    echo "  ⚠️  打包部分完成（某些目录可能不存在）" | tee -a "${CICD_LOG}"
    tar czf "${PACKAGE_FILE}" -C "${CI_DIR}/archives" "${PROJECT}/${VERSION}/manifest.yaml" 2>/dev/null || true
}

echo "  ✅ 打包完成: ${PACKAGE_FILE} ($(du -h "${PACKAGE_FILE}" | cut -f1))" | tee -a "${CICD_LOG}"

# --------------------------------------------------
# 3. 上传（占位）
# --------------------------------------------------
echo "" | tee -a "${CICD_LOG}"
echo "[3/3] 上传产物..." | tee -a "${CICD_LOG}"

if [ -n "${CJC_UPLOAD_URL:-}" ]; then
    echo "  ⟳ 上传到 ${CJC_UPLOAD_URL} ..." | tee -a "${CICD_LOG}"

    if command -v curl &>/dev/null; then
        curl -s -X PUT \
            -H "Content-Type: application/gzip" \
            -H "Authorization: Bearer ${CJC_UPLOAD_TOKEN:-}" \
            --data-binary "@${PACKAGE_FILE}" \
            "${CJC_UPLOAD_URL}/${PACKAGE_NAME}.tar.gz" \
            && echo "  ✅ 上传成功" | tee -a "${CICD_LOG}" \
            || echo "  ⚠️  上传失败（非阻塞）" | tee -a "${CICD_LOG}"
    else
        echo "  ⚠️  curl 不可用，无法上传" | tee -a "${CICD_LOG}"
    fi
else
    echo "  ⚠️  未配置 CJC_UPLOAD_URL，跳过上传" | tee -a "${CICD_LOG}"
    echo "  设置环境变量可启用上传:" | tee -a "${CICD_LOG}"
    echo "    export CJC_UPLOAD_URL=https://your-registry.example.com/packages" | tee -a "${CICD_LOG}"
    echo "    export CJC_UPLOAD_TOKEN=your-token" | tee -a "${CICD_LOG}"
fi

echo "" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"
echo " 上传完成" | tee -a "${CICD_LOG}"
echo "============================================" | tee -a "${CICD_LOG}"
