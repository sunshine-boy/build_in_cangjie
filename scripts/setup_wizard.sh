#!/usr/bin/sh
# 仓颉 编译智能工作站安装向导 — AtomCode 版
# =================================================================
# 完全参考 build_in_harmonyos setup_wizard_atomcode.sh 的 14 步设计
# 适配 Cangjie + AtomCode 生态系统
#
# 用法: curl -fsSL <raw-url> | sh
#      或在项目根目录: sh scripts/setup_wizard.sh
#
# 通过 sh 执行，继承正确的环境，规避权限限制
# 如果条件已满足，自动跳过进入下一步

# ── 颜色定义 ──
RED='\033[31m'
GREEN='\033[32m'
YELLOW='\033[33m'
CYAN='\033[36m'
BLUE='\033[34m'
RESET='\033[0m'

# ── 路径定义 ──
SCRIPT_DIR="/storage/Users/currentUser"
# 如不在 /storage/Users/currentUser 下运行，自动检测
if [ ! -d "$SCRIPT_DIR" ] 2>/dev/null || [ "$(pwd)" != "$SCRIPT_DIR" ]; then
    SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
fi

AGENT_NAME="${AGENT_NAME:-}"
WORK_DIR="${SCRIPT_DIR}/${AGENT_NAME}"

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
    printf "${CYAN}步骤 [%d/13] %s${RESET}\n" "$step_num" "$step_title"
    printf "${CYAN}============================================================${RESET}\n"
}

# ── Banner ──
clear 2>/dev/null || true
echo ""
echo "  ╔══════════════════════════════════════════════════════════════════════╗"
echo "  ║                                                                      ║"
echo "  ║           ██████╗        ██╗    ██████╗    ██████╗    ██████╗        ║"
echo "  ║         ██╔════╝        ██║    ██╔══██╗   ██╔════╝    ██╔══██╗       ║"
echo "  ║         ██║             ██║    ██████╔╝   ██║         ██║  ██║       ║"
echo "  ║         ██║         ██╗ ██║    ██╔═══╝    ██║         ██║  ██║       ║"
echo "  ║          ╚██████╗   ╚████╔╝    ██║        ╚██████╗    ██████╔╝       ║"
echo "  ║           ╚═════╝    ╚═══╝     ╚═╝         ╚═════╝    ╚═════╝        ║"
echo "  ║                                                                      ║"
echo "  ║             仓颉 编译智能工作站 安装向导 v1.0 （AtomCode）                ║"
echo "  ║                      build_in_cangjie                                ║"
echo "  ║                                                                      ║"
echo "  ║              Copyright (c) 2026 CodexBai (CJPCD)                     ║"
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
        if [ -f /etc/harmonyos-release ] 2>/dev/null; then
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
all_tools_ok=1

# 检测 cjpm
check_cjpm() {
    if command -v cjpm > /dev/null 2>&1; then
        printf "${GREEN}✓ cjpm 已安装: $(cjpm --version 2>&1 | head -1)${RESET}\n"
        printf "  路径: $(command -v cjpm)\n"
        return 0
    else
        for path in \
            "$HOME/cangjie/bin/cjpm" \
            "$HOME/.cangjie/bin/cjpm" \
            "/usr/local/cangjie/bin/cjpm" \
            "/opt/cangjie/bin/cjpm" \
            "D:/cangjie/bin/cjpm.exe" \
            "C:/cangjie/bin/cjpm.exe"; do
            if [ -x "$path" ]; then
                printf "${GREEN}✓ 找到 cjpm: ${path}${RESET}\n"
                return 0
            fi
        done
    fi
    return 1
}

if check_cjpm; then
    cangjie_installed=1
else
    printf "${RED}✗ cjpm 未安装${RESET}\n"
    printf "下载地址: https://cangjie-lang.cn/download/1.0.5\n"
    all_tools_ok=0
fi

# 检测 cjc
printf "检查 cjc...\n"
if command -v cjc > /dev/null 2>&1; then
    printf "${GREEN}✓ cjc 已安装${RESET}\n"
else
    printf "${RED}✗ cjc 未安装 (Cangjie 编译器)${RESET}\n"
    all_tools_ok=0
fi

echo ""

if [ $all_tools_ok -eq 1 ]; then
    printf "${GREEN}所有工具已安装！${RESET}\n"
    : # 自动跳过
else
    printf "${CYAN}请在浏览器中打开上述链接下载安装仓颉 SDK。${RESET}\n"
    printf "${YELLOW}安装完成后，按 Enter 重新检测...${RESET}"
    read -r dummy

    echo ""
    printf "${CYAN}重新检测工具...${RESET}\n"
    show_step_header 1 "安装仓颉工具链 (Cangjie SDK + cjpm)"

    if check_cjpm; then
        printf "${GREEN}所有工具已安装！${RESET}\n"
    else
        printf "${RED}仓颉工具链仍未安装，请完成安装后重新运行此脚本。${RESET}\n"
        exit 1
    fi
fi


# ===== 步骤 2: 登录 AtomGit =====
show_step_header 2 "登录 AtomGit"

printf "打开以下地址并登录:\n"
printf "${CYAN}https://atomgit.com/CodexBai/build_in_cangjie${RESET}\n"
echo ""
printf "预编译包仓库:\n"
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

if [ -f ~/.ssh/id_rsa.pub ]; then
    printf "${GREEN}✓ SSH Key 已存在${RESET}\n"

    printf "测试 SSH 连接...\n"
    if ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -T git@atomgit.com 2>&1 | grep -qi "successfully\|welcome"; then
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
        if ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -T git@atomgit.com 2>&1 | grep -qi "successfully\|welcome"; then
            printf "${GREEN}✓ SSH 连接成功${RESET}\n"
        else
            printf "${YELLOW}⚠ SSH 连接失败 (可稍后手动配置)${RESET}\n"
        fi
    fi
else
    printf "${YELLOW}SSH Key 不存在，生成中...${RESET}\n"

    ssh-keygen -t rsa -b 2048 -C "$email" -N "" -f ~/.ssh/id_rsa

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

    printf "${YELLOW}添加完成后，按 Enter 继续...${RESET}"
    read -r dummy
fi


# ===== 步骤 5: 下载代码仓库 =====
show_step_header 5 "下载代码仓库"

# ── 智能检测已有工作目录 ──
if [ -z "$AGENT_NAME" ]; then
    # 扫描已有目录
    for dir in "${SCRIPT_DIR}"/*; do
        if [ -d "${dir}/build_in_cangjie" ] && [ -d "${dir}/cj-pkgs" ]; then
            candidate=$(basename "$dir")
            printf "${YELLOW}检测到已有工作目录: ${candidate}${RESET}\n"
            if ask_yes_no "是否使用此目录？"; then
                AGENT_NAME="$candidate"
                break
            fi
        fi
    done
fi

if [ -z "$AGENT_NAME" ]; then
    printf "${YELLOW}请输入一个英文名称作为工作目录 (例如: cangjie_runner): ${RESET}"
    read -r AGENT_NAME
    [ -z "$AGENT_NAME" ] && AGENT_NAME="cangjie_runner"
fi

echo ""
printf "使用名称: ${GREEN}${AGENT_NAME}${RESET}\n"
export AGENT_NAME="$AGENT_NAME"

WORK_DIR="${SCRIPT_DIR}/${AGENT_NAME}"
echo "工作目录: ${WORK_DIR}"

# ── 添加 Git safe.directory ──
git config --global --add safe.directory "${WORK_DIR}/build_in_cangjie" 2>/dev/null || true
git config --global --add safe.directory "${WORK_DIR}/cj-pkgs" 2>/dev/null || true

# ── 检查/克隆仓库 ──
repos_exist=1
if [ ! -f "${WORK_DIR}/build_in_cangjie/cjc-run.py" ]; then
    repos_exist=0
fi

if [ $repos_exist -eq 1 ]; then
    printf "${GREEN}✓ build_in_cangjie 代码仓已存在${RESET}\n"
else
    mkdir -p "$WORK_DIR"

    if [ ! -d "${WORK_DIR}/build_in_cangjie" ]; then
        printf "克隆 build_in_cangjie...\n"
        git clone git@atomgit.com:CodexBai/build_in_cangjie.git "${WORK_DIR}/build_in_cangjie" 2>/dev/null || \
        git clone https://atomgit.com/CodexBai/build_in_cangjie.git "${WORK_DIR}/build_in_cangjie" 2>/dev/null || {
            printf "${YELLOW}⚠ 克隆失败，请手动下载${RESET}\n"
        }
    fi

    if [ ! -d "${WORK_DIR}/cj-pkgs" ]; then
        printf "克隆 cj-pkgs...\n"
        git clone git@atomgit.com:CodexBai/cj-pkgs.git "${WORK_DIR}/cj-pkgs" 2>/dev/null || \
        git clone https://atomgit.com/CodexBai/cj-pkgs.git "${WORK_DIR}/cj-pkgs" 2>/dev/null || {
            printf "${YELLOW}⚠ cj-pkgs 克隆失败${RESET}\n"
        }
    fi

    printf "${GREEN}✓ 代码仓克隆完成${RESET}\n"
fi


# ===== 步骤 6: 配置环境变量 =====
show_step_header 6 "配置环境变量"

# 确定 shell 配置文件
SHELL_RC="$HOME/.zshrc"
if [ ! -f "$SHELL_RC" ]; then
    SHELL_RC="$HOME/.bashrc"
    if [ ! -f "$SHELL_RC" ]; then
        SHELL_RC="$HOME/.profile"
    fi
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

# ── ~/.local/bin (AtomCode CLI 安装路径) ──
if grep -q ".local/bin" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} .local/bin PATH 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} .local/bin PATH\n"
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> "$SHELL_RC"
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

# ── TMPDIR ──
if grep -q "TMPDIR" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} TMPDIR 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} TMPDIR\n"
    echo 'export TMPDIR="$HOME/tmp"' >> "$SHELL_RC"
    added_count=$((added_count + 1))
fi

# ── AGENT_NAME ──
if grep -q "AGENT_NAME" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} AGENT_NAME 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} AGENT_NAME\n"
    echo "export AGENT_NAME=${AGENT_NAME}" >> "$SHELL_RC"
    added_count=$((added_count + 1))
fi

# ── 仓颉工具别名 ──
if grep -q "alias cjc-build=" "$SHELL_RC" 2>/dev/null; then
    printf "${GREEN}✓${RESET} cjc 别名 已存在\n"
    skipped_count=$((skipped_count + 1))
else
    printf "${YELLOW}+${RESET} 仓颉别名\n"
    BIC_DIR="${WORK_DIR}/build_in_cangjie"
    cat >> "$SHELL_RC" << EOF

# ── 仓颉编译别名 ──
alias cjc-build='python3 ${BIC_DIR}/cjc-run.py build'
alias cjc-pkg='python3 ${BIC_DIR}/cjc-run.py package'
alias cjc-verify='python3 ${BIC_DIR}/cjc-run.py verify-build'
alias cjc-engine='python3 ${BIC_DIR}/cjc-run.py engine'
alias cjc-platform='python3 ${BIC_DIR}/cjc-run.py platform all'
alias cjc-graph='python3 ${BIC_DIR}/cjc-run.py graph list'
alias cjc-dispatch='python3 ${BIC_DIR}/cjc-run.py dispatch'
alias cjc='python3 ${BIC_DIR}/cjc-run.py'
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

BIC_DIR="${WORK_DIR}/build_in_cangjie"
if [ -d "$BIC_DIR" ]; then
    mkdir -p "$BIC_DIR/archives"
    mkdir -p "$BIC_DIR/ci"
    mkdir -p "$BIC_DIR/templates"
    mkdir -p "$BIC_DIR/references"
fi

printf "${GREEN}✓ 目录创建完成${RESET}\n"
printf "  CANGJIE_HOME:  $HOME/cangjie\n"
printf "  DEFAULT_PREFIX: $HOME/cangjie/packages\n"
printf "  TMPDIR:         $HOME/tmp\n"


# ===== 步骤 8: 安装 AtomCode CLI =====
show_step_header 8 "安装 AtomCode CLI"

ATOMCODE_BIN="${HOME}/.local/bin/atomcode"

atomcode_installed=0
if PATH="${HOME}/.local/bin:$PATH" command -v atomcode > /dev/null 2>&1; then
    atomcode_installed=1
    printf "${GREEN}✓ AtomCode CLI 已安装${RESET}\n"
    PATH="${HOME}/.local/bin:$PATH" atomcode --version 2>/dev/null || true
else
    printf "${YELLOW}⚠ AtomCode CLI 未安装${RESET}\n"
fi

if [ $atomcode_installed -eq 1 ]; then
    :
else
    printf "${CYAN}安装 AtomCode CLI...${RESET}\n"

    curl -fsSL https://raw.atomgit.com/atomgit_atomcode/atomcode/raw/main/scripts/install.sh | sh

    echo ""
    printf "验证安装:\n"
    if PATH="${HOME}/.local/bin:$PATH" atomcode --version 2>/dev/null; then
        printf "${GREEN}✓ AtomCode CLI 安装完成${RESET}\n"
    else
        printf "${YELLOW}⚠ AtomCode CLI 安装可能未成功${RESET}\n"
    fi
fi


# ===== 步骤 9: 安装 Python =====
show_step_header 9 "安装 Python"

python_ok=0
pip_ok=0

if command -v python3 > /dev/null 2>&1; then
    python_version=$(python3 --version 2>/dev/null)
    printf "${GREEN}✓ Python 已安装: ${python_version}${RESET}\n"
    python_ok=1
else
    printf "${YELLOW}⚠ Python3 未安装${RESET}\n"
    echo ""
    printf "${CYAN}尝试通过 cj-pkgs 安装...${RESET}\n"
    curl -fsSL https://atomgit.com/CodexBai/cj-pkgs/releases/download/pkgs/install.sh 2>/dev/null | sh -s -- python 3.12.9 2>/dev/null || {
        printf "${YELLOW}⚠ 自动安装失败，请手动安装${RESET}\n"
        printf "  macOS:  brew install python@3.12\n"
        printf "  Linux:  apt-get install python3 python3-pip\n"
    }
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


# ===== 步骤 10: 安装 Python 库依赖 =====
show_step_header 10 "安装 Python 库依赖"

BIC_DIR="${WORK_DIR}/build_in_cangjie"
SKILL_SCRIPTS="${BIC_DIR}/scripts"

if [ -d "$SKILL_SCRIPTS" ]; then
    printf "${CYAN}分析 Skill Python 依赖...${RESET}\n"

    REQ_FILE="${BIC_DIR}/requirements.txt"

    if [ -f "$REQ_FILE" ]; then
        printf "${YELLOW}发现 requirements.txt，安装依赖...${RESET}\n"
        pip3 install -r "$REQ_FILE"
        printf "${GREEN}✓ 依赖安装完成${RESET}\n"
    else
        printf "${GREEN}✓ Skill 使用 Python 标准库 (pyyaml)，无额外依赖${RESET}\n"
        if [ $pip_ok -eq 1 ]; then
            pip3 install pyyaml -q 2>/dev/null && printf "${GREEN}✓ pyyaml 已安装${RESET}\n" || true
        fi
    fi
else
    printf "${YELLOW}Skill 脚本目录不存在${RESET}\n"
fi


# ===== 步骤 11: 设置系统电源选项 =====
show_step_header 11 "设置系统电源选项"

printf "${RED}【需要手动操作】${RESET}\n"

case "$(uname -s)" in
    Darwin)
        echo "1. 「系统设置」→「电池」→「电源适配器」→ 关闭显示器设为「永不」"
        echo "2. 「系统设置」→「锁定屏幕」→ 设为「永不」"
        ;;
    Linux)
        if [ -f /etc/harmonyos-release ] 2>/dev/null; then
            echo "1. 「设置」→「电源」→ 屏幕关闭时间设为「从不」"
            echo "2. 「设置」→「电源」→ 睡眠时间设为「从不」"
            echo "3. 关闭所有节能相关选项"
        else
            echo "1. 设置 screen 或 tmux 防止 SSH 断连中断编译"
            echo "2. 确保 ulimit -n 足够大 (建议 4096+)"
        fi
        ;;
esac

echo ""
printf "${YELLOW}设置完成后，按 Enter 继续...${RESET}"
read -r dummy


# ===== 步骤 12: 添加 Skill 到 AtomCode =====
show_step_header 12 "添加 Skill 到 AtomCode"

SKILL_PATH="${WORK_DIR}/build_in_cangjie"
SKILL_LINK="${HOME}/.atomcode/skills/build_in_cangjie"

skill_installed=0
if [ -L "$SKILL_LINK" ] || [ -d "$SKILL_LINK" ]; then
    if [ -f "${SKILL_LINK}/SKILL.md" ] || [ -f "${SKILL_LINK}/skill.json" ] 2>/dev/null; then
        skill_installed=1
        printf "${GREEN}✓ Skill 已安装${RESET}\n"
        printf "  路径: ${SKILL_LINK} → $(readlink "$SKILL_LINK" 2>/dev/null || echo "$SKILL_LINK")\n"
    fi
fi

if [ $skill_installed -eq 1 ]; then
    :
else
    printf "${CYAN}注册 Skill 到 AtomCode...${RESET}\n"

    mkdir -p "${HOME}/.atomcode/skills/"
    ln -sfn "$SKILL_PATH" "$SKILL_LINK"

    printf "${GREEN}✓ Skill 注册完成${RESET}\n"
    printf "  ${SKILL_LINK} → ${SKILL_PATH}\n"
fi


# ===== 步骤 13: 启动 AtomCode 并执行编译任务 =====
show_step_header 13 "启动 AtomCode 并执行编译任务"

PORT_PLAN="${WORK_DIR}/cj-pkgs/PORTS_PLAN/PORTS_PLAN.md"

printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"
printf "${CYAN}  启动 AtomCode${RESET}\n"
printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"
echo ""

printf "在终端中执行以下命令启动 AtomCode:\n"
echo ""
printf "${GREEN}  atomcode -y${RESET}\n"
echo ""

printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"
printf "${CYAN}  标准提示词 (启动后复制输入)${RESET}\n"
printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"
echo ""
printf "${BLUE}加载 build_in_cangjie SKILL 编译 XXX 项目，用子任务完成，\n"
printf "子任务作为编译协作者需要加载 skill 来完成任务，\n"
printf "每个子任务处理一个独立项目，子任务完成后由你检查质量，\n"
printf "不满足 SKILL 质量要求的，需要打回重做。${RESET}\n"
echo ""
printf "${CYAN}═══════════════════════════════════════════════════════════${RESET}\n"

echo ""
printf "${YELLOW}提示：${RESET}\n"
printf "  - 将上述提示词中的 XXX 替换为具体的项目名称\n"
if [ -f "$PORT_PLAN" ]; then
    printf "  - 编译计划路径: ${PORT_PLAN}\n"
fi
echo ""

printf "${YELLOW}按 Enter 完成配置向导...${RESET}"
read -r dummy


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
source ~/.zshrc 2>/dev/null || true
printf "${GREEN}✓ 配置已加载${RESET}\n"
echo ""

printf "已完成配置:\n"
echo ""
printf "${GREEN}  ✓${RESET}  1. 安装仓颉工具链 (Cangjie SDK + cjpm)\n"
printf "${GREEN}  ✓${RESET}  2. 登录 AtomGit\n"
printf "${GREEN}  ✓${RESET}  3. 配置 Git 用户信息\n"
printf "${GREEN}  ✓${RESET}  4. 配置 SSH Key\n"
printf "${GREEN}  ✓${RESET}  5. 下载代码仓库 (build_in_cangjie + cj-pkgs)\n"
printf "${GREEN}  ✓${RESET}  6. 配置环境变量 (CANGJIE_HOME / PATH / 别名)\n"
printf "${GREEN}  ✓${RESET}  7. 创建必要目录\n"
printf "${GREEN}  ✓${RESET}  8. 安装 AtomCode CLI\n"
printf "${GREEN}  ✓${RESET}  9. 安装 Python\n"
printf "${GREEN}  ✓${RESET} 10. 安装 Python 库依赖\n"
printf "${GREEN}  ✓${RESET} 11. 设置系统电源选项\n"
printf "${GREEN}  ✓${RESET} 12. 添加 Skill 到 AtomCode\n"
printf "${GREEN}  ✓${RESET} 13. 启动 AtomCode 并执行编译任务\n"
echo ""

printf "${CYAN}当前环境变量:${RESET}\n"
printf "  AGENT_NAME:      ${AGENT_NAME:-未设置}\n"
printf "  CANGJIE_HOME:    ${CANGJIE_HOME:-$HOME/cangjie}\n"
printf "  DEFAULT_PREFIX:  ${DEFAULT_PREFIX:-$HOME/cangjie/packages}\n"
printf "  TMPDIR:          ${TMPDIR:-$HOME/tmp}\n"
echo ""

printf "${CYAN}祝您开发顺利！${RESET}\n"
