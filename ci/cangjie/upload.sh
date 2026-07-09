#!/usr/bin/env bash
# ============================================================
# ci/cangjie/upload.sh — 构建产物上传到 cj-pkgs
# ============================================================
# 用法: bash ci/cangjie/upload.sh <项目名> <版本> [--commit] [--push]
#
# 功能:
#   将构建产物打包并推送到 cj-pkgs 仓库:
#   1. 打包产物
#   2. 复制 ../cj-pkgs/packages/
#   3. (可选) git commit + push
#
# 环境变量:
#   CJ_PKGS_DIR    — cj-pkgs 仓库目录 (默认: ../cj-pkgs)
#   AUTO_COMMIT    — 自动 git commit (默认 0)
#   AUTO_PUSH      — 自动 git push   (默认 0)
# ============================================================

set -euo pipefail

CI_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CICD_LOG="${CI_DIR}/ci/cangjie/upload.log"

PROJECT="${1:-}"
VERSION="${2:-}"
FLAG_COMMIT=0
FLAG_PUSH=0

# 解析可选标志
for arg in "$@"; do
    case "$arg" in
        --commit) FLAG_COMMIT=1 ;;
        --push)   FLAG_PUSH=1   ;;
    esac
done

if [ -z "$PROJECT" ] || [ -z "$VERSION" ]; then
    echo "用法: bash ci/cangjie/upload.sh <项目名> <版本> [--commit] [--push]"
    exit 1
fi

# 环境变量覆盖
CJ_PKGS_DIR="${CJ_PKGS_DIR:-${CI_DIR}/../cj-pkgs}"
[ "${AUTO_COMMIT:-0}" = "1" ] && FLAG_COMMIT=1
[ "${AUTO_PUSH:-0}" = "1" ]   && FLAG_PUSH=1

exec > >(tee -a "${CICD_LOG}") 2>&1

echo "============================================"
echo " Cangjie CI — 产物上传到 cj-pkgs"
echo " 项目: ${PROJECT} v${VERSION}"
echo " 时间: $(date '+%Y-%m-%d %H:%M:%S')"
echo " cj-pkgs 目录: ${CJ_PKGS_DIR}"
echo "============================================"

# --------------------------------------------------
# 1. 确认构建产物存在
# --------------------------------------------------
echo ""
echo "[1/4] 检查构建产物..."

ARCHIVE_PATH="${CI_DIR}/archives/${PROJECT}/${VERSION}"
if [ ! -d "${ARCHIVE_PATH}" ]; then
    echo "  ❌ 未找到构建产物: ${ARCHIVE_PATH}"
    exit 1
fi

# 找到 packaging 目录下的 tar.gz
PACKAGING_DIR="${ARCHIVE_PATH}/packaging"
TARBALLS=()
if [ -d "${PACKAGING_DIR}" ]; then
    while IFS= read -r -d '' f; do
        TARBALLS+=("$f")
    done < <(find "${PACKAGING_DIR}" -name "*.tar.gz" -print0 2>/dev/null || true)
fi

if [ ${#TARBALLS[@]} -eq 0 ]; then
    echo "  ⚠️  未找到打包产物，尝试从 archives 顶层查找..."
    while IFS= read -r -d '' f; do
        TARBALLS+=("$f")
    done < <(find "${ARCHIVE_PATH}" -maxdepth 1 -name "*.tar.gz" -print0 2>/dev/null || true)
fi

if [ ${#TARBALLS[@]} -eq 0 ]; then
    echo "  ❌ 未找到任何 .tar.gz 产物"
    exit 1
fi

echo "  ✅ 找到 ${#TARBALLS[@]} 个打包产物"

# --------------------------------------------------
# 2. 复制到 cj-pkgs/packages/
# --------------------------------------------------
echo ""
echo "[2/4] 复制到 cj-pkgs/packages/..."

PKGS_DIR="${CJ_PKGS_DIR}/packages"
mkdir -p "${PKGS_DIR}"

for tarball in "${TARBALLS[@]}"; do
    base=$(basename "$tarball")
    cp -v "$tarball" "${PKGS_DIR}/${base}"
    echo "  ✅ 复制: ${base}"

    # 复制 .sha256
    sha_file="${tarball}.sha256"
    if [ -f "$sha_file" ]; then
        cp -v "$sha_file" "${PKGS_DIR}/${base}.sha256"
    fi

    # 复制 .sbom.json
    sbom_file="${tarball%.tar.gz}.sbom.json"
    if [ -f "$sbom_file" ]; then
        cp -v "$sbom_file" "${PKGS_DIR}/$(basename "$sbom_file")"
    fi
done

echo "  ✅ 全部复制完成"

# --------------------------------------------------
# 3. (可选) git commit
# --------------------------------------------------
if [ "${FLAG_COMMIT}" = "1" ]; then
    echo ""
    echo "[3/4] Git commit..."

    if [ ! -d "${CJ_PKGS_DIR}/.git" ]; then
        echo "  ⚠️  cj-pkgs 目录不是 git 仓库，跳过 commit"
    else
        cd "${CJ_PKGS_DIR}"
        git add -A
        if git diff --cached --quiet; then
            echo "  ℹ️  无变更，跳过 commit"
        else
            git commit -m "chore: 自动更新预编译包 ${PROJECT} v${VERSION}"
            echo "  ✅ Commit 完成"
        fi
        cd "${CI_DIR}"
    fi
else
    echo ""
    echo "[3/4] 跳过 git commit (使用 --commit 启用)"
fi

# --------------------------------------------------
# 4. (可选) git push
# --------------------------------------------------
if [ "${FLAG_PUSH}" = "1" ]; then
    echo ""
    echo "[4/4] Git push..."

    if [ ! -d "${CJ_PKGS_DIR}/.git" ]; then
        echo "  ⚠️  cj-pkgs 目录不是 git 仓库，跳过 push"
    else
        cd "${CJ_PKGS_DIR}"
        git push
        echo "  ✅ Push 完成"
        cd "${CI_DIR}"
    fi
else
    echo ""
    echo "[4/4] 跳过 git push (使用 --push 启用)"
fi

echo ""
echo "============================================"
echo " 上传完成"
echo "============================================"
