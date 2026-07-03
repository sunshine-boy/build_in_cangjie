#!/usr/bin/env bash
# ============================================================
#  scripts/macos-codesign.sh — macOS 代码签名与公证
# ============================================================
#
# 用法:
#   bash scripts/macos-codesign.sh <binary_or_bundle_path>
#
# 环境变量 (CI Secrets):
#   APPLE_DEVELOPER_ID   — Developer ID Application 证书标识
#   APPLE_TEAM_ID        — Apple Developer Team ID
#   APPLE_APP_PASSWORD   — App-specific password (用于公证)
#   APPLE_KEYCHAIN_PASS  — 临时 keychain 密码 (CI 使用)
#
# 前提:
#   1. Apple Developer Program 会员 ($99/年)
#   2. Developer ID Application 证书 (Xcode → Preferences → Accounts)
#   3. App-specific password (appleid.apple.com → App-Specific Passwords)
#
# 参考:
#   https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution
# ============================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

TARGET="${1:-}"
if [ -z "$TARGET" ]; then
    echo -e "${RED}用法: $0 <binary_or_bundle_path>${NC}"
    exit 1
fi

if [ ! -e "$TARGET" ]; then
    echo -e "${RED}目标不存在: $TARGET${NC}"
    exit 1
fi

# ================================================================
#  检查凭证
# ================================================================
check_credentials() {
    local missing=0

    if [ -z "${APPLE_DEVELOPER_ID:-}" ]; then
        echo -e "${YELLOW}⚠️  APPLE_DEVELOPER_ID 未设置 (跳过签名)${NC}"
        missing=1
    fi
    if [ -z "${APPLE_TEAM_ID:-}" ]; then
        echo -e "${YELLOW}⚠️  APPLE_TEAM_ID 未设置 (跳过签名)${NC}"
        missing=1
    fi
    if [ -z "${APPLE_APP_PASSWORD:-}" ]; then
        echo -e "${YELLOW}⚠️  APPLE_APP_PASSWORD 未设置 (跳过公证)${NC}"
    fi

    return $missing
}

# ================================================================
#  代码签名
# ================================================================
sign_binary() {
    echo -e "${GREEN}🔐 代码签名: $TARGET${NC}"

    # 移除旧签名 (如有)
    codesign --remove-signature "$TARGET" 2>/dev/null || true

    # 签名 (使用 hardened runtime 以支持公证)
    codesign --force --sign "${APPLE_DEVELOPER_ID}" \
        --options runtime \
        --timestamp \
        --verbose \
        "$TARGET"

    echo -e "${GREEN}✅ 签名完成${NC}"
    codesign -dvvv "$TARGET" 2>&1 | head -5
}

# ================================================================
#  创建 ZIP (公证要求)
# ================================================================
create_notarization_package() {
    local target_name
    target_name=$(basename "$TARGET")
    local zip_name="${target_name}.zip"

    echo -e "${GREEN}📦 创建公证包: ${zip_name}${NC}"

    # 公证只接受 .zip / .dmg / .pkg
    cd "$(dirname "$TARGET")"
    ditto -c -k --keepParent "$target_name" "$zip_name"

    echo "$(pwd)/$zip_name"
}

# ================================================================
#  提交公证
# ================================================================
submit_notarization() {
    local zip_path="$1"

    if [ -z "${APPLE_APP_PASSWORD:-}" ]; then
        echo -e "${YELLOW}⚠️  跳过公证 (需要 APPLE_APP_PASSWORD)${NC}"
        echo "   手动公证: xcrun notarytool submit $zip_path --apple-id <id> --password <pw> --team-id <team>"
        return 0
    fi

    echo -e "${GREEN}📤 提交公证: $zip_path${NC}"

    local result
    result=$(xcrun notarytool submit "$zip_path" \
        --apple-id "${APPLE_DEVELOPER_ID}" \
        --password "${APPLE_APP_PASSWORD}" \
        --team-id "${APPLE_TEAM_ID}" \
        --wait 2>&1)

    echo "$result"

    if echo "$result" | grep -q "status: Accepted"; then
        echo -e "${GREEN}✅ 公证通过${NC}"
        return 0
    else
        echo -e "${RED}❌ 公证失败${NC}"

        # 获取详细日志
        local submission_id
        submission_id=$(echo "$result" | grep "id:" | awk '{print $2}')
        if [ -n "$submission_id" ]; then
            echo "详细日志:"
            xcrun notarytool log "$submission_id" \
                --apple-id "${APPLE_DEVELOPER_ID}" \
                --password "${APPLE_APP_PASSWORD}" \
                --team-id "${APPLE_TEAM_ID}"
        fi
        return 1
    fi
}

# ================================================================
#  装订票据 (Staple)
# ================================================================
staple_ticket() {
    echo -e "${GREEN}📎 装订公证票据: $TARGET${NC}"

    xcrun stapler staple "$TARGET" 2>&1 || {
        echo -e "${YELLOW}⚠️  装订失败 (目标可能非 bundle)${NC}"
    }

    xcrun stapler validate "$TARGET" 2>&1 || true
}

# ================================================================
#  验证签名
# ================================================================
verify_signature() {
    echo -e "${GREEN}🔍 验证签名: $TARGET${NC}"

    if ! codesign --verify --verbose "$TARGET" 2>&1; then
        echo -e "${RED}❌ 签名验证失败${NC}"
        return 1
    fi

    # 检查 Hardened Runtime
    if codesign -d --entitlements - "$TARGET" 2>/dev/null | grep -q "com.apple.security"; then
        echo -e "${GREEN}✅ Hardened Runtime 已启用${NC}"
    fi
}

# ================================================================
#  主流程
# ================================================================

main() {
    echo "══════════════════════════════════════════════════════"
    echo "  macOS 代码签名与公证"
    echo "══════════════════════════════════════════════════════"
    echo "  目标: $TARGET"
    echo ""

    # 检测平台
    if [[ "$(uname -s)" != "Darwin" ]]; then
        echo -e "${YELLOW}⚠️  非 macOS 环境, 跳过签名${NC}"
        exit 0
    fi

    # 检查签名工具
    if ! command -v codesign &>/dev/null; then
        echo -e "${RED}❌ codesign 不可用 (需要 Xcode Command Line Tools)${NC}"
        exit 1
    fi

    # 步骤 1: 检查凭证
    if ! check_credentials; then
        echo -e "${YELLOW}⏭️  凭证不完整, 跳过签名流程${NC}"
        exit 0
    fi

    # 步骤 2: 签名
    sign_binary

    # 步骤 3: 验证
    verify_signature

    # 步骤 4: 公证 (仅在设置 APPLE_APP_PASSWORD 时)
    if [ -n "${APPLE_APP_PASSWORD:-}" ]; then
        local zip_path
        zip_path=$(create_notarization_package)
        if submit_notarization "$zip_path"; then
            staple_ticket
        fi
        # 清理临时 zip
        rm -f "$zip_path"
    fi

    echo ""
    echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
    echo -e "${GREEN}  ✅ macOS 签名流程完成${NC}"
    echo -e "${GREEN}══════════════════════════════════════════════════════${NC}"
}

main
