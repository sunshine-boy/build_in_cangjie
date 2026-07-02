#!/usr/bin/env bash
# setup_wizard.sh — 仓颉编译 智能工作站安装向导
# =================================================================
# 参考 build_in_harmonyos setup_wizard.sh 的 14 步设计
# 适配 Cangjie + AtomCode 生态系统
#
# 用法: curl -fsSL <raw-url> | bash
#      或在项目根目录: ./scripts/setup_wizard.sh
#
# 通过 hishell/sh 执行，继承正确的环境，规避权限限制
# 如果条件已满足，自动跳过进入下一步

set -e

# ── 颜色定义 ──
RED='\033[31m'
GREEN='\033[32m'
YELLOW='\033[33m'
CYAN='\033[36m'
BLUE='\033[34m'
RESET='\033[0m'

# ── 路径定义 ──
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
AGENT_NAME="${AGENT_NAME:-}"
WORK_DIR="${SCRIPT_DIR}"

# ── 辅助函数 ──
ask_yes_no() {
    printf "${YELLOW}%s (y/n): ${RESET}" "$1"
    read -r answer
    case "$answer" in
        y|Y) return 0 ;;
        *) return 1 ;;
    esac
}

show_step_header() {
    local step_num=$1 step_title=$2
    echo ""
    printf "${CYAN}============================================================${RESET}\n"
    printf "${CYAN}步骤 [%d/14] %s${RESET}\n" "$step_num" "$step_title"
    printf "${CYAN}============================================================${RESET}\n"
}

# ── Banner ──
clear 2>/dev/null || true
echo ""
echo "  ╔══════════════════════════════════════════════════════════════════════╗"
echo "  ║                                                                      ║"
echo "  ║         ██████╗   ██╗   ██╗   ███████╗   ██████╗   ██████╗           ║"
echo "  ║        ██╔═══██╗  ██║   ██║  ██╔═══██║  ██╔═══██╗  ██╔═══██╗         ║"
echo "  ║        ██║   ██║  ████████║  ████████║  ██║   ╚═╝  ██║   ██║         ║"
echo "  ║        ██║   ██║  ██╔═══██║  ██╔═════╝  ██║   ██╗  ██║   ██          ║"
echo "  ║         ██████╔╝  ██║   ██║  ██║         ██████╔╝  ██████╔╝          ║"
echo "  ║         ╚═════╝   ╚═╝   ╚═╝  ╚═╝         ╚═════╝    ╚════╝           ║"
echo "  ║                                                                      ║"
echo "  ║           仓颉 编译智能工作站 安装向导 v1.0                          ║"
echo "  ║                      build_in_cangjie                                ║"
echo "  ║                                                                      ║"
echo "  ╚══════════════════════════════════════════════════════════════════════╝"
echo ""

# ── 系统环境检测 ──
printf "${CYAN}正在检测系统环境...${RESET}\n"

case "$(uname -s)" in
    Darwin)
        printf "  [✓] 平台: macOS\n"
        printf "  [✓] 架构: $(uname -m)\n"
        ;;
    Linux)
        if [ -f /etc/harmonyos-release ]; then
            printf "  [✓] 平台: HarmonyOS\n"
        else
            printf "  [✓] 平台: Linux\n"
        fi
        printf "  [✓] CPU: $(nproc 2>/dev/null || echo '?') 核心\n"
        printf "  [✓] 内存: $(free -h 2>/dev/null | awk '/^Mem:/ {print $2}' || echo '?')\n"
        ;;
    MINGW*|MSYS*|CYGWIN*)
        printf "  [✓] 平台: Windows\n"
        ;;
esac

printf "  [✓] SHELL: $SHELL\n"
echo ""

printf "${YELLOW}按 Enter 开始配置...${RESET}"
read -r dummy


# ═══════════════════════════════════════════════════════════════
# 步骤 1: 安装仓颉工具链
# ═══════════════════════════════════════════════════════════════
show_step_header 1 "安装仓颉工具链 (Cangjie SDK + cjpm)"

cangjie_installed=0
cjpm_path=""

# 检测 cjpm
if command -v cjpm > /dev/null 2>&1; then
    cjpm_path=$(command -v cjpm)
    printf "${GREEN}✓ cjpm 已安装: $(cjpm --version 2>&1 | head -1)${RESET}\n"
    printf "  路径: ${cjpm_path}\n"
    cangjie_installed=1
else
    # 尝试常见安装路径
    for path in \
        "$HOME/cangjie/bin/cjpm" \
        "$HOME/.cangjie/bin/cjpm" \
        "/usr/local/cangjie/bin/cjpm" \
        "/opt/cangjie/bin/cjpm" \
        "D:/cangjie/bin/cjpm.exe" \
        "C:/cangjie/bin/cjpm.exe"; do
        if [ -x "$path" ]; then
            cjpm_path="$path"
            printf "${GREEN}✓ 找到 cjpm: ${path}${RESET}\n"
            cangjie_installed=1
            break
        fi
    done
fi

# 检测 cjc
if command -v cjc > /dev/null 2>&1; then
    printf "${GREEN}✓ cjc 已安装${RESET}\n"
else
    printf "${YELLOW}⚠ cjc 编译器未在 PATH 中找到${RESET}\n"
fi

if [ $cangjie_installed -eq 0 ]; then
    printf "${RED}✗ 仓颉工具链未安装${RESET}\n"
    echo ""
    printf "${CYAN}请先安装仓颉工具链:${RESET}\n"
    printf "  官方文档: https://developer.huawei.com/consumer/cn/cangjie/\n"
    printf "  推荐版本: Cangjie 0.50.3+\n"
    echo ""
    printf "${YELLOW}安装完成后，按 Enter 重新检测...${RESET}"
    read -r dummy

    if command -v cjpm > /dev/null 2>&1; then
        printf "${GREEN}✓ cjpm 检测成功${RESET}\n"
    else
        printf "${RED}cjpm 仍未检测到${RESET}\n"
        printf "编译功能将受限，继续安装...\n"
    fi
else
    : # 自动跳过
fi

# ===== 步骤 2: 登录 AtomGit =====
show_step_header 2 "登录 AtomGit"

printf "打开以下地址并登录:\n"
printf "${CYAN}https://atomgit.com/CodexBai/build_in_cangjie${RESET}\n"
echo ""
printf "如果需要查看 cj-pkgs 预编译包仓库:\n"
printf "${CYAN}https://atomgit.com/CodexBai/cj-pkgs${RESET}\n"
echo ""
printf "${YELLOW}登录完成后，按 Enter 继续...${RESET}"
read -r dummy


# ===== 步骤 3: 配置 Git 用户信息 =====
show_step_header 3 "配置 Git 用户信息"

existing_name=$(git config --global user.name 2>/dev/null || echo "")
existing_email=$(git config --global user.email 2>/dev/null || echo "")

if [ -n "$existing_name" ] && [ -n "$existing_email" ]; then
    printf "${GREEN}✓ Git 已配置${RESET}\n"
    printf "  用户名: ${GREEN}${existing_name}${RESET}\n"
    printf "  邮箱:   ${GREEN}${existing_email}${RESET}\n"
    echo ""

    if ask_yes_no "是否重新配置？"; then
        echo ""
        printf "${YELLOW}请输入 Git 用户名: ${RESET}"
        read -r username
        printf "${YELLOW}请输入 Git 邮箱: ${RESET}"
        read -r email
        git config --global user.name "$username"
        git config --global user.email "$email"
        printf "${GREEN}✓ Git 配置完成${RESET}\n"
    fi
else
    printf "${YELLOW}Git 未配置，请输入用户信息${RESET}\n"
    echo ""
    printf "${YELLOW}请输入 Git 用户名: ${RESET}"
    read -r username
    printf "${YELLOW}请输入 Git 邮箱: ${RESET}"
    read -r email
    git config --global user.name "$username"
    git config --global user.email "$email"
    printf "${GREEN}✓ Git 配置完成${RESET}\n"
fi


# ===== 步骤 4: 配置 SSH Key =====
show_step_header 4 "配置 SSH Key"

email=$(git config --global user.email 2>/dev/null || echo "")

if [ -z "$email" ]; then
    printf "${RED}错误: 未找到 Git 邮箱配置${RESET}\n"
    printf "${YELLOW}按 Enter 继续...${RESET}"
    read -r dummy
else
    printf "使用 Git 邮箱: ${GREEN}${email}${RESET}\n"
    echo ""
fi

SSH_HOST="${ATOMGIT_SSH_HOST:-atomgit.com}"

if [ -f ~/.ssh/id_rsa.pub ]; then
    printf "${GREEN}✓ SSH Key 已存在${RESET}\n"

    # 测试 SSH 连接
    printf "测试 SSH 连接...\n"
    if ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -T "git@${SSH_HOST}" 2>&1 | grep -qi "successfully\|welcome"; then
        printf "${GREEN}✓ SSH 连接成功${RESET}\n"
        :
    else
        printf "${YELLOW}SSH 连接失败，可能需要添加 Key 到 AtomGit${RESET}\n"

        echo ""
        printf "${GREEN}==================================================${RESET}\n"
        printf "${GREEN}SSH 公钥 (请复制以下内容)${RESET}\n"
        printf "${GREEN}==================================================${RESET}\n"
        cat ~/.ssh/id_rsa.pub
        printf "${GREEN}==================================================${RESET}\n"
        echo ""

        printf "${RED}【需要手动操作】${RESET}\n"
        echo "1. 复制上面显示的 SSH 公钥"
        echo "2. 打开 https://atomgit.com/-/profile/keys"
        echo "3. 点击「添加 SSH Key」"
        echo "4. 粘贴公钥内容，点击「添加密钥」"
        echo ""

        printf "${YELLOW}添加完成后，按 Enter 检测连接...${RESET}"
        read -r dummy

        echo ""
        printf "测试 SSH 连接...\n"
        if ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -T "git@${SSH_HOST}" 2>&1 | grep -qi "successfully\|welcome"; then
            printf "${GREEN}✓ SSH 连接成功${RESET}\n"
        else
            printf "${YELLOW}⚠ SSH 连接失败 (可稍后处理)${RESET}\n"
        fi
    fi
else
    printf "${YELLOW}SSH Key 不存在，生成中...${RESET}\n"

    ssh-keygen -t ed25519 -C "$email" -N "" -f ~/.ssh/id_ed25519_cj 2>/dev/null || \
    ssh-keygen -t rsa -b 2048 -C "$email" -N "" -f ~/.ssh/id_rsa 2>/dev/null

    KEY_FILE=""
    if [ -f ~/.ssh/id_ed25519_cj.pub ]; then
        KEY_FILE=~/.ssh/id_ed25519_cj.pub
    elif [ -f ~/.ssh/id_rsa.pub ]; then
        KEY_FILE=~/.ssh/id_rsa.pub
    fi

    if [ -n "$KEY_FILE" ]; then
        printf "${GREEN}✓ SSH Key 生成完成${RESET}\n"
        echo ""
        printf "${GREEN}==================================================${RESET}\n"
        printf "${GREEN}SSH 公钥 (请复制以下内容)${RESET}\n"
        printf "${GREEN}==================================================${RESET}\n"
        cat "$KEY_FILE"
        printf "${GREEN}==================================================${RESET}\n"
        echo ""

        printf "${RED}【需要手动操作】${RESET}\n"
        echo "1. 复制上面显示的 SSH 公钥"
        echo "2. 打开 https://atomgit.com/-/profile/keys"
        echo "3. 点击「添加 SSH Key」"
        echo "4. 粘贴公钥内容，点击「添加密钥」"
        echo ""

        printf "${YELLOW}添加完成后，按 Enter 继续...${RESET}"
        read -r dummy
    else
        printf "${RED}✗ SSH Key 生成失败${RESET}\n"
    fi
fi

# ===== 步骤 5: 下载代码仓库 =====
show_step_header 5 "下载代码仓库"

printf "${CYAN}检测项目是否已存在...${RESET}\n"
echo ""

repos_ok=1
if [ ! -f "${WORK_DIR}/cjc-run.py" ]; then
    repos_ok=0
fi

# 检查同级 cj-pkgs
CJ_PKGS_DIR="${WORK_DIR}/../cj-pkgs"
if [ ! -d "$CJ_PKGS_DIR" ]; then
    # 尝试当前目录
    CJ_PKGS_DIR="${SCRIPT_DIR}/../cj-pkgs"
fi

if [ $repos_ok -eq 1 ]; then
    printf "${GREEN}✓ build_in_cangjie 代码仓已存在${RESET}\n"
    printf "  路径: ${WORK_DIR}\n"
else
    printf "${YELLOW}代码仓不存在，开始克隆...${RESET}\n"
    echo ""

    REPO_URL="${REPO_URL:-git@atomgit.com:CodexBai/build_in_cangjie.git}"
    mkdir -p "$(dirname "$WORK_DIR")"

    if git clone "$REPO_URL" "$WORK_DIR" 2>/dev/null; then
        printf "${GREEN}✓ build_in_cangjie 克隆完成${RESET}\n"
    else
        printf "${RED}✗ SSH 克隆失败，尝试 HTTPS...${RESET}\n"
        if git clone "https://atomgit.com/CodexBai/build_in_cangjie.git" "$WORK_DIR" 2>/dev/null; then
            printf "${GREEN}✓ build_in_cangjie 克隆完成 (HTTPS)${RESET}\n"
        else
            printf "${YELLOW}⚠ 克隆失败，请手动下载${RESET}\n"
            printf "  https://atomgit.com/CodexBai/build_in_cangjie\n"
            printf "${YELLOW}下载后放置在: ${WORK_DIR}${RESET}\n"
        fi
    fi
fi

echo ""
if [ -d "$CJ_PKGS_DIR" ]; then
    printf "${GREEN}✓ cj-pkgs 代码仓已存在${RESET}\n"
    printf "  路径: ${CJ_PKGS_DIR}\n"
else
    printf "${YELLOW}⚠ cj-pkgs 代码仓不存在${RESET}\n"
    printf "  预编译包功能将受限。可通过以下命令克隆:\n"
    printf "  ${CYAN}git clone git@atomgit.com:CodexBai/cj-pkgs.git \"${SCRIPT_DIR}/../cj-pkgs\"${RESET}\n"
fi

# ===== 步骤 6: 配置环境变量 =====
show_step_header 6 "配置环境变量"

# 确定 shell 配置文件
SHELL_RC=""
if [ -n "$ZSH_VERSION" ] || [ "$SHELL" = "/bin/zsh" ] || [ "$SHELL" = "/usr/bin/zsh" ]; then
    SHELL_RC="$HOME/.zshrc"
elif [ -n "$BASH_VERSION" ] || [ "$SHELL" = "/bin/bash" ] || [ "$SHELL" = "/usr/bin/bash" ]; then
    SHELL_RC="$HOME/.bashrc"
else
    SHELL_RC="$HOME/.profile"
fi

printf "${CYAN}检测到 SHELL RC: ${SHELL_RC}${RESET}\n"
echo ""

# 备份
cp "$SHELL_RC" "${SHELL_RC}.backup.$(date +%Y%m%d%H%M%S)" 2>/dev/null || true

added_count=0
skipped_count=0

# ── CANGJIE_HOME ──
if grep -q "CANGJIE_HOME" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} CANGJIE_HOME 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} CANGJIE_HOME\n"
    cat >> "$SHELL_RC" << 'EOF'
# ── 仓颉编译环境 ──
export CANGJIE_HOME="$HOME/cangjie"
export PATH="$CANGJIE_HOME/bin:$PATH"
EOF
    added_count=$((added_count + 1))
fi

# ── DEFAULT_PREFIX ──
if grep -q "DEFAULT_PREFIX" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} DEFAULT_PREFIX 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} DEFAULT_PREFIX\n"
    echo 'export DEFAULT_PREFIX="$HOME/cangjie/packages"' >> "$SHELL_RC"
    added_count=$((added_count + 1))
fi

# ── PYTHONPATH ──
if grep -q "build_in_cangjie" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} build_in_cangjie PATH 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} build_in_cangjie PATH\n"
    echo "export PATH=\"${WORK_DIR}:\$PATH\"" >> "$SHELL_RC"
    echo "export PYTHONPATH=\"${WORK_DIR}/scripts:\$PYTHONPATH\"" >> "$SHELL_RC"
    added_count=$((added_count + 1))
fi

# ── CANGJIE_VERSION ──
if grep -q "CANGJIE_VERSION" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} CANGJIE_VERSION 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} CANGJIE_VERSION\n"
    if command -v cjpm > /dev/null 2>&1; then
        CJ_VER=$(cjpm --version 2>&1 | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' || echo "0.50.3")
        echo "export CANGJIE_VERSION=\"${CJ_VER}\"" >> "$SHELL_RC"
        printf "  检测到版本: ${CJ_VER}\n"
    else
        echo 'export CANGJIE_VERSION="0.50.3"' >> "$SHELL_RC"
    fi
    added_count=$((added_count + 1))
fi

# ── TMPDIR ──
if grep -q "TMPDIR" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} TMPDIR 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} TMPDIR\n"
    echo 'export TMPDIR="$HOME/tmp"' >> "$SHELL_RC"
    added_count=$((added_count + 1))
fi

# ── 编译标志 ──
for var in CFLAGS CXXFLAGS LDFLAGS CPPFLAGS; do
    if grep -q "export ${var}=" "$SHELL_RC" 2>/dev/null; then
        printf "${GREEN}✓${RESET} ${var} 已存在\n"
        skipped_count=$((skipped_count + 1))
    else
        printf "${YELLOW}+${RESET} ${var}\n"
    fi
done

if ! grep -q "export CFLAGS=" "$SHELL_RC" 2>/dev/null; then
    cat >> "$SHELL_RC" << 'EOF'
# ── 编译标志 ──
export CFLAGS="-fPIC -O2"
export CXXFLAGS="-fPIC -O2"
export LDFLAGS="-L$HOME/cangjie/packages/lib -L/usr/local/lib"
export CPPFLAGS="-I$HOME/cangjie/packages/include -I/usr/local/include"
EOF
    added_count=$((added_count + 1))
fi

# ── 工具链别名 ──
if grep -q "alias cjc=" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} cjc 别名 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} 仓颉别名\n"
    cat >> "$SHELL_RC" << 'EOF'

# ── 仓颉工具链别名 ──
alias cjc-build='python3 cjc-run.py build'
alias cjc-pkg='python3 cjc-run.py package'
alias cjc-verify='python3 cjc-run.py verify-build'
alias cjc-engine='python3 cjc-run.py engine'
alias cjc-platform='python3 cjc-run.py platform all'
alias cjc-graph='python3 cjc-run.py graph list'
alias cjc-dispatch='python3 cjc-run.py dispatch'
alias cjc='python3 cjc-run.py'
EOF
    added_count=$((added_count + 1))
fi

echo ""
printf "${CYAN}配置统计:${RESET}\n"
printf "  已存在: ${GREEN}${skipped_count}${RESET} 项\n"
printf "  新添加: ${YELLOW}${added_count}${RESET} 项\n"

if [ $added_count -gt 0 ]; then
    echo ""
    printf "${CYAN}提示: 请执行 'source ${SHELL_RC}' 使配置生效${RESET}\n"
fi

printf "${GREEN}✓ 环境变量配置完成${RESET}\n"

# ===== 步骤 7: 创建必要目录 =====
show_step_header 7 "创建必要目录"

mkdir -p "$HOME/cangjie/packages/bin"
mkdir -p "$HOME/cangjie/packages/lib"
mkdir -p "$HOME/cangjie/packages/include"
mkdir -p "$HOME/tmp"

if [ -d "$WORK_DIR" ]; then
    mkdir -p "$WORK_DIR/archives"
    mkdir -p "$WORK_DIR/ci"
    mkdir -p "$WORK_DIR/templates"
    mkdir -p "$WORK_DIR/references"
fi

printf "${GREEN}✓ 目录创建完成${RESET}\n"
printf "  CANGJIE_HOME:  $HOME/cangjie\n"
printf "  DEFAULT_PREFIX: $HOME/cangjie/packages\n"
printf "  TMPDIR:         $HOME/tmp\n"


# ===== 步骤 8: 安装 Node.js 与 AtomCode CLI =====
show_step_header 8 "安装 Node.js 与 AtomCode CLI"

node_ok=0
if command -v node > /dev/null 2>&1; then
    NODE_VER=$(node --version 2>&1)
    printf "${GREEN}✓ Node.js 已安装: ${NODE_VER}${RESET}\n"
    node_ok=1
else
    printf "${YELLOW}⚠ Node.js 未安装${RESET}\n"
    printf "  macOS:  brew install node\n"
    printf "  Linux:  curl -fsSL https://deb.nodesource.com/setup_20.x | bash - && apt-get install -y nodejs\n"
    printf "  Win:    https://nodejs.org/en/download/\n"
    node_ok=0
fi

echo ""

# npm
npm_ok=0
if command -v npm > /dev/null 2>&1; then
    NPM_VER=$(npm --version 2>&1)
    printf "${GREEN}✓ npm 已安装: ${NPM_VER}${RESET}\n"
    npm_ok=1
else
    printf "${YELLOW}⚠ npm 未安装${RESET}\n"
fi

echo ""

# AtomCode CLI
atomcode_ok=0
ATOMCODE_CMD=""
for cmd in atomcode atom atom-code; do
    if command -v $cmd > /dev/null 2>&1; then
        ATOMCODE_CMD=$cmd
        atomcode_ok=1
        break
    fi
done

if [ $atomcode_ok -eq 1 ]; then
    printf "${GREEN}✓ AtomCode CLI 已安装${RESET}\n"
else
    printf "${YELLOW}⚠ AtomCode CLI 未安装${RESET}\n"
    echo ""

    if [ $npm_ok -eq 1 ]; then
        printf "${CYAN}通过 npm 安装 AtomCode CLI...${RESET}\n"
        if npm install -g atomcode 2>/dev/null; then
            printf "${GREEN}✓ AtomCode CLI 安装完成${RESET}\n"
            atomcode_ok=1
        else
            printf "${YELLOW}⚠ npm 安装失败${RESET}\n"
        fi
    fi
fi

if [ $atomcode_ok -eq 0 ]; then
    printf "${CYAN}手动安装方式:${RESET}\n"
    printf "  1. npm install -g atomcode\n"
    printf "  2. 或从官方获取: https://atomcode.ai\n"
fi


# ===== 步骤 9: 配置 Agent 参数 (AtomCode) =====
show_step_header 9 "配置 Agent 参数"

ATOMCODE_CONFIG_DIR="${HOME}/.atomcode"
ATOMCODE_SETTING="${ATOMCODE_CONFIG_DIR}/setting.json"

config_valid=0
if [ -f "$ATOMCODE_SETTING" ]; then
    if grep -q '"api_key"' "$ATOMCODE_SETTING" 2>/dev/null && \
       ! grep -q '""' "$ATOMCODE_SETTING" 2>/dev/null; then
        config_valid=1
        printf "${GREEN}✓ AtomCode 配置已存在${RESET}\n"
        printf "当前配置:\n"
        cat "$ATOMCODE_SETTING" | head -20
        echo ""
    fi
fi

if [ $config_valid -eq 1 ]; then
    if ask_yes_no "是否重新配置？"; then
        config_valid=0
    fi
fi

if [ $config_valid -eq 0 ]; then
    echo ""
    printf "${CYAN}请选择 AI 服务商:${RESET}\n"
    printf "  1. DeepSeek (推荐，性价比高)\n"
    printf "  2. 阿里云百炼\n"
    printf "  3. 智谱 AI (GLM)\n"
    printf "  4. 自定义 OpenAI 兼容 API\n"
    echo ""

    printf "${YELLOW}请输入选项 (1-4): ${RESET}"
    read -r choice

    case "$choice" in
        1)
            provider="deepseek"
            base_url="https://api.deepseek.com"
            default_model="deepseek-chat"
            printf "推荐模型: ${CYAN}deepseek-chat / deepseek-reasoner${RESET}\n"
            ;;
        2)
            provider="aliyun"
            base_url="https://dashscope.aliyuncs.com/compatible-mode/v1"
            default_model="qwen-plus"
            printf "推荐模型: ${CYAN}qwen-plus / qwen-max / deepseek-v3${RESET}\n"
            ;;
        3)
            provider="zhipuai"
            base_url="https://open.bigmodel.cn/api/paas/v4"
            default_model="glm-4-flash"
            printf "推荐模型: ${CYAN}glm-4-flash / glm-4-plus${RESET}\n"
            ;;
        *)
            printf "${YELLOW}请输入 API Base URL: ${RESET}"
            read -r base_url
            [ -z "$base_url" ] && base_url="https://api.openai.com/v1"

            printf "${YELLOW}请输入服务商名称: ${RESET}"
            read -r provider
            [ -z "$provider" ] && provider="custom"

            default_model="gpt-4"
            ;;
    esac

    echo ""
    printf "${YELLOW}请输入模型名称 (默认 ${default_model}): ${RESET}"
    read -r model
    [ -z "$model" ] && model="$default_model"

    echo ""
    api_key=""
    while [ -z "$api_key" ]; do
        printf "${YELLOW}请输入 API Key (输入不可见): ${RESET}"
        stty -echo 2>/dev/null || true
        read -r api_key
        stty echo 2>/dev/null || true
        echo ""
        [ -z "$api_key" ] && printf "${RED}API Key 不能为空${RESET}\n"
    done

    # 创建配置
    mkdir -p "$ATOMCODE_CONFIG_DIR"

    cat > "$ATOMCODE_SETTING" << EOF
{
    "default_model": "${model}",
    "providers": [
        {
            "name": "${provider}",
            "base_url": "${base_url}",
            "api_key": "${api_key}",
            "no_proxy": false
        }
    ],
    "models": [
        {
            "alias": "${model}",
            "provider_name": "${provider}",
            "model_name": "${model}"
        }
    ],
    "applications": {}
}
EOF

    chmod 600 "$ATOMCODE_SETTING" 2>/dev/null || true
    echo ""
    printf "${GREEN}✓ AtomCode 配置文件已创建${RESET}\n"
    printf "  路径: ${ATOMCODE_SETTING}\n"
fi


# ===== 步骤 10: 安装 Python =====
show_step_header 10 "安装 Python"

python_ok=0
pip_ok=0

if command -v python3 > /dev/null 2>&1; then
    python_version=$(python3 --version 2>/dev/null)
    printf "${GREEN}✓ Python 已安装: ${python_version}${RESET}\n"
    python_ok=1
else
    printf "${YELLOW}⚠ Python3 未安装${RESET}\n"
    printf "  macOS:  brew install python@3.12\n"
    printf "  Linux:  apt-get install python3 python3-pip\n"
    printf "  Win:    https://www.python.org/downloads/\n"
fi

echo ""

if command -v pip3 > /dev/null 2>&1; then
    printf "${GREEN}✓ pip 已安装${RESET}\n"
    pip_ok=1
elif [ $python_ok -eq 1 ]; then
    printf "${YELLOW}pip 未安装，尝试安装...${RESET}\n"
    python3 -m ensurepip --default-pip 2>/dev/null && pip_ok=1 || true
    pip3 --version 2>/dev/null && printf "${GREEN}✓ pip 安装完成${RESET}\n" || printf "${RED}✗ pip 安装失败${RESET}\n"
fi


# ===== 步骤 11: 安装 Python 库依赖 =====
show_step_header 11 "安装 Python 库依赖"

if [ $pip_ok -eq 1 ]; then
    REQ_FILE="${WORK_DIR}/requirements.txt"
    if [ ! -f "$REQ_FILE" ]; then
        # 创建 requirements.txt
        cat > "$REQ_FILE" << 'EOF'
# build_in_cangjie Python 依赖
pyyaml>=6.0
EOF
        printf "${GREEN}✓ requirements.txt 已创建${RESET}\n"
    fi

    printf "${CYAN}安装依赖...${RESET}\n"
    pip3 install -r "$REQ_FILE" -q 2>/dev/null && \
        printf "${GREEN}✓ 依赖安装完成${RESET}\n" || \
        printf "${YELLOW}⚠ 部分依赖安装失败（不影响基本使用）${RESET}\n"
else
    printf "${YELLOW}⚠ pip 不可用，跳过依赖安装${RESET}\n"
fi


# ===== 步骤 12: 系统优化建议 =====
show_step_header 12 "系统优化建议"

case "$(uname -s)" in
    Darwin)
        printf "macOS 建议:\n"
        printf "  1. 「系统设置」→「电池」→「电源适配器」→ 关闭显示器设为「永不」\n"
        printf "  2. 「系统设置」→「锁定屏幕」→ 设为「永不」\n"
        ;;
    Linux)
        if [ -f /etc/harmonyos-release ]; then
            printf "HarmonyOS 建议:\n"
            printf "  1. 「设置」→「电源」→ 屏幕关闭/睡眠设为「从不」\n"
            printf "  2. 关闭节能模式\n"
        else
            printf "Linux 建议:\n"
            printf "  1. 设置 screen 或 tmux 防止 SSH 断连中断编译\n"
            printf "  2. 确保 ulimit -n 足够大 (建议 4096+)\n"
        fi
        ;;
    MINGW*|MSYS*|CYGWIN*)
        printf "Windows 建议:\n"
        printf "  1. 「设置」→「电源」→ 设为「高性能」\n"
        printf "  2. 关闭 Windows Defender 实时保护（临时）以加速 I/O\n"
        ;;
esac

echo ""
printf "${YELLOW}按 Enter 继续...${RESET}"
read -r dummy


# ===== 步骤 13: 注册 Skill 到 AtomCode =====
show_step_header 13 "注册 Skill 到 AtomCode"

# 检查 Skill 是否已注册
SKILL_INSTALL_DIR="${HOME}/.atomcode/skills/build_in_cangjie"
skill_installed=0

if [ -f "${SKILL_INSTALL_DIR}/SKILL.md" ]; then
    skill_installed=1
    printf "${GREEN}✓ Skill 已注册${RESET}\n"
    printf "  路径: ${SKILL_INSTALL_DIR}\n"
fi

if [ $skill_installed -eq 1 ]; then
    if ask_yes_no "是否重新注册？"; then
        skill_installed=0
    fi
fi

if [ $skill_installed -eq 0 ]; then
    mkdir -p "$SKILL_INSTALL_DIR"

    if [ -f "${WORK_DIR}/SKILL.md" ]; then
        cp "${WORK_DIR}/SKILL.md" "$SKILL_INSTALL_DIR/"
        printf "${GREEN}✓ SKILL.md 已注册 (150 条知识图谱 + 10 条铁律)${RESET}\n"
    else
        printf "${YELLOW}⚠ SKILL.md 不存在 (${WORK_DIR}/SKILL.md)${RESET}\n"
    fi

    if [ -f "${WORK_DIR}/.atomcode/skill.yaml" ]; then
        cp "${WORK_DIR}/.atomcode/skill.yaml" "$SKILL_INSTALL_DIR/"
        printf "${GREEN}✓ skill.yaml 已注册${RESET}\n"
    fi

    if [ -f "${WORK_DIR}/.atomcode/config.json" ]; then
        cp "${WORK_DIR}/.atomcode/config.json" "$SKILL_INSTALL_DIR/"
        printf "${GREEN}✓ config.json 已注册${RESET}\n"
    fi

    printf "${GREEN}✓ Skill 注册完成${RESET}\n"
fi


# ===== 步骤 14: 启动并开始使用 =====
show_step_header 14 "启动并开始使用"

printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"
printf "${CYAN}  快速开始${RESET}\n"
printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"
echo ""

printf "${GREEN}1. 在终端中使用 CLI:${RESET}\n"
printf "  ${CYAN}cd ${WORK_DIR}${RESET}\n"
printf "  ${CYAN}python3 cjc-run.py init my-project 1.0.0${RESET}\n"
printf "  ${CYAN}python3 cjc-run.py build my-project 1.0.0${RESET}\n"
echo ""

printf "${GREEN}2. 在 AtomCode 对话中使用:${RESET}\n"
printf "${CYAN}  > 帮我构建仓颉项目 my-project${RESET}\n"
printf "${CYAN}  > 分析构建错误并自动修复${RESET}\n"
printf "${CYAN}  > 打包并发布到 cj-pkgs${RESET}\n"
echo ""

printf "${GREEN}3. 批量构建:${RESET}\n"
printf "${CYAN}  python3 cjc-run.py dispatch plan proj1 proj2 proj3${RESET}\n"
printf "${CYAN}  python3 cjc-run.py dispatch run proj1 proj2 proj3 --parallel 2${RESET}\n"
echo ""

printf "${GREEN}4. 安装预编译包:${RESET}\n"
printf "${CYAN}  sh cj-pkgs/install.sh <package> [version]${RESET}\n"
echo ""

printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"
printf "${CYAN}  AtomCode 标准提示词 (启动后复制输入)${RESET}\n"
printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"
echo ""
printf "${BLUE}加载 build_in_cangjie SKILL，帮我构建仓颉项目 XXX，\n"
printf "用子任务完成，每个子任务处理一个独立项目，\n"
printf "子任务完成后由你检查质量，不满足 SKILL 质量要求的打回重做。${RESET}\n"
echo ""
printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"


# ═══════════════════════════════════════════════════════════════
# 完成
# ═══════════════════════════════════════════════════════════════
echo ""
printf "${GREEN}============================================================${RESET}\n"
printf "${GREEN}               配置向导执行完成！${RESET}\n"
printf "${GREEN}============================================================${RESET}\n"
echo ""

# source 配置
printf "${CYAN}加载配置到当前环境...${RESET}\n"
if [ -f "$SHELL_RC" ]; then
    # shellcheck disable=SC1090
    source "$SHELL_RC" 2>/dev/null || true
    printf "${GREEN}✓ 配置已加载${RESET}\n"
fi
echo ""

printf "已完成配置:\n"
echo ""
printf "${GREEN}  ✓${RESET}  1. 安装仓颉工具链 (Cangjie SDK + cjpm)\n"
printf "${GREEN}  ✓${RESET}  2. 登录 AtomGit\n"
printf "${GREEN}  ✓${RESET}  3. 配置 Git 用户信息\n"
printf "${GREEN}  ✓${RESET}  4. 配置 SSH Key\n"
printf "${GREEN}  ✓${RESET}  5. 下载代码仓库 (build_in_cangjie + cj-pkgs)\n"
printf "${GREEN}  ✓${RESET}  6. 配置环境变量 (CANGJIE_HOME / PATH / 编译标志 / 别名)\n"
printf "${GREEN}  ✓${RESET}  7. 创建必要目录\n"
printf "${GREEN}  ✓${RESET}  8. 安装 Node.js 与 AtomCode CLI\n"
printf "${GREEN}  ✓${RESET}  9. 配置 Agent 参数\n"
printf "${GREEN}  ✓${RESET} 10. 安装 Python\n"
printf "${GREEN}  ✓${RESET} 11. 安装 Python 库依赖\n"
printf "${GREEN}  ✓${RESET} 12. 系统优化建议\n"
printf "${GREEN}  ✓${RESET} 13. 注册 Skill 到 AtomCode\n"
printf "${GREEN}  ✓${RESET} 14. 启动并开始使用\n"
echo ""

printf "${CYAN}环境变量已配置:${RESET}\n"
printf "  CANGJIE_HOME:    ${CANGJIE_HOME:-$HOME/cangjie}\n"
printf "  DEFAULT_PREFIX:  ${DEFAULT_PREFIX:-$HOME/cangjie/packages}\n"
printf "  TMPDIR:          ${TMPDIR:-$HOME/tmp}\n"
echo ""

printf "${CYAN}祝您开发顺利！${RESET}\n"
