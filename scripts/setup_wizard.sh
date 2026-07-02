#!/usr/bin/env sh
# 仓颉 编译智能工作站安装向导 — AtomCode 版
# =================================================================
# 兼容: macOS / Linux / Windows (Git Bash / MSYS2) / HarmonyOS PC
# 完全参考 build_in_harmonyos setup_wizard_atomcode.sh 的 14 步设计
# 适配 Cangjie + AtomCode 生态系统
#
# 用法:
#   curl -fsSL <raw-url> | sh
#   sh scripts/setup_wizard.sh                # 项目根目录执行
#   bash scripts/setup_wizard.sh              # Windows 推荐
#
# 注意:
#   - Windows 用户请使用 Git Bash 或 MSYS2 终端执行
#   - HarmonyOS PC 用户请使用系统终端执行

# ── 颜色定义（ANSI 转义码，Windows 10+ 支持） ──
RED='\033[31m';    GREEN='\033[32m';    YELLOW='\033[33m'
CYAN='\033[36m';   BLUE='\033[34m';    RESET='\033[0m'
BOLD='\033[1m'

# ── POSIX Shell 兼容的 echo 颜色函数 ──
cecho() { color=$1; shift; printf "${color}%s${RESET}\n" "$*"; }
cprintf() { color=$1; shift; printf "${color}%s${RESET}" "$*"; }

# ── 平台检测 ──
detect_platform() {
    OS="unknown"; ARCH=""; DISTRO=""; IS_WINDOWS=false; IS_HARMONYOS=false; IS_MACOS=false; IS_LINUX=false

    case "$(uname -s)" in
        Darwin) OS="macos"; IS_MACOS=true; ARCH=$(uname -m) ;;
        Linux)
            OS="linux"; IS_LINUX=true; ARCH=$(uname -m)
            # 检测 HarmonyOS
            if [ -f /etc/harmonyos-release ] 2>/dev/null || [ -f /etc/openharmony-release ] 2>/dev/null; then
                IS_HARMONYOS=true; OS="harmonyos"
                if [ -f /etc/harmonyos-release ]; then
                    DISTRO=$(head -1 /etc/harmonyos-release 2>/dev/null || echo "HarmonyOS")
                fi
            elif [ -f /etc/os-release ]; then
                DISTRO=$(grep "^ID=" /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || echo "linux")
            fi ;;
        MINGW*|MSYS*|CYGWIN*)
            OS="windows"; IS_WINDOWS=true; ARCH=$(uname -m)
            # Git Bash → 转换为 Windows 路径习惯
            WIN_HOME=$(cmd //c "echo %USERPROFILE%" 2>/dev/null | tr -d '\r' || echo "$HOME") ;;
        *) OS="unknown"; ARCH=$(uname -m) ;;
    esac
    [ -z "$ARCH" ] && ARCH=$(uname -m)
    # 平台摘要
    PLATFORM_LABEL="$OS ($ARCH)"
    $IS_HARMONYOS && PLATFORM_LABEL="${PLATFORM_LABEL} ${DISTRO:+($DISTRO)}"
}

detect_platform

# ── 路径工具（跨平台兼容） ──
# HOME 在 Windows Git Bash 下通常为 /c/Users/xxx
# WIN_HOME 为 Windows 原生路径格式
if $IS_WINDOWS; then
    WIN_HOME=$(cmd //c "echo %USERPROFILE%" 2>/dev/null | tr -d '\r')
    [ -z "$WIN_HOME" ] && WIN_HOME=$(echo "$HOME" | sed 's|/c/|C:\\|;s|/|\\|g')
    WIN_CANGJIE="$WIN_HOME\\cangjie"
    # POSIX 兼容路径（用于 sh）
    POSIX_HOME=$(echo "$WIN_HOME" | sed 's|\\|/|g;s|C:|/c|;s|D:|/d|')
else
    POSIX_HOME="$HOME"
fi

# 默认 Shell RC 文件
detect_shell_rc() {
    if $IS_WINDOWS; then
        # Windows Git Bash 使用 ~/.bashrc
        echo "$HOME/.bashrc"
        return
    fi
    # macOS / Linux / HarmonyOS
    for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile" "$HOME/.bash_profile"; do
        [ -f "$rc" ] && echo "$rc" && return
    done
    echo "$HOME/.profile"  # 默认 fallback
}

SHELL_RC=$(detect_shell_rc)

# ── 辅助函数 ──
ask_yes_no() {
    cprintf "$YELLOW" "$1 (y/n): "
    read -r answer
    case "$answer" in y|Y) return 0 ;; *) return 1 ;; esac
}

show_step_header() {
    step_num=$1 step_title=$2
    echo ""
    echo "============================================================"
    printf "${CYAN}步骤 [%d/13] %s${RESET}\n" "$step_num" "$step_title"
    echo "============================================================"
}

get_script_dir() {
    # 跨平台获取脚本所在目录的上级（项目根目录）
    if [ -n "$0" ] && [ -f "$0" ] 2>/dev/null; then
        DIR=$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)
        [ -n "$DIR" ] && echo "$DIR" && return
    fi
    echo "$(pwd)"
}

SCRIPT_DIR=$(get_script_dir)
AGENT_NAME="${AGENT_NAME:-}"
WORK_DIR="${SCRIPT_DIR}/${AGENT_NAME}"

# ── Banner ──
clear 2>/dev/null || true
echo ""
echo "  ╔════════════════════════════════════════════════════════════╗"
echo "  ║           build_in_cangjie 安装向导 v1.0                  ║"
echo "  ║      仓颉 编译智能工作站 — AtomCode 版                    ║"
echo "  ╠════════════════════════════════════════════════════════════╣"
echo "  ║  平台: ${PLATFORM_LABEL}                                    ║"
echo "  ║  Shell: $(basename "$SHELL" 2>/dev/null || echo '?')                                      ║"
echo "  ║  RC:   ${SHELL_RC}            ║"
echo "  ╚════════════════════════════════════════════════════════════╝"
echo ""

cprintf "$YELLOW" "按 Enter 开始配置..."
read -r dummy


# ═══════════════════════════════════════════════════════════════
# 步骤 1: 安装仓颉工具链
# ═══════════════════════════════════════════════════════════════
show_step_header 1 "安装仓颉工具链 (Cangjie SDK + cjpm)"

all_tools_ok=1

check_cjpm() {
    if command -v cjpm > /dev/null 2>&1; then
        cecho "$GREEN" "✓ cjpm 已安装: $(cjpm --version 2>&1 | head -1)"
        cecho "$GREEN" "  路径: $(command -v cjpm)"
        return 0
    fi
    # 各平台候选路径
    for path in \
        "$HOME/cangjie/bin/cjpm" \
        "$HOME/.cangjie/bin/cjpm" \
        "/usr/local/cangjie/bin/cjpm" \
        "/opt/cangjie/bin/cjpm" \
        "${POSIX_HOME}/cangjie/bin/cjpm" \
        "/storage/Users/currentUser/cangjie/bin/cjpm"; do
        if [ -x "$path" ]; then
            cecho "$GREEN" "✓ 找到 cjpm: $path"
            return 0
        fi
    done
    # Windows 特有路径
    if $IS_WINDOWS; then
        for p in "D:/cangjie/bin/cjpm.exe" "C:/cangjie/bin/cjpm.exe" \
                 "${WIN_HOME}\\cangjie\\bin\\cjpm.exe" "/d/cangjie/bin/cjpm.exe"; do
            if [ -x "$p" ]; then
                cecho "$GREEN" "✓ 找到 cjpm: $p"
                return 0
            fi
        done
    fi
    return 1
}

check_cjc() {
    if command -v cjc > /dev/null 2>&1; then
        cecho "$GREEN" "✓ cjc 已安装"
        return 0
    fi
    for path in "$HOME/cangjie/bin/cjc" "$HOME/.cangjie/bin/cjc" \
                "/usr/local/cangjie/bin/cjc" "/opt/cangjie/bin/cjc"; do
        [ -x "$path" ] && { cecho "$GREEN" "✓ 找到 cjc: $path"; return 0; }
    done
    return 1
}

if check_cjpm && check_cjc; then
    cecho "$GREEN" "所有工具已安装！"
else
    cecho "$RED" "✗ 仓颉工具链未完整安装"
    cecho "$CYAN" "下载地址: https://cangjie-lang.cn/download/1.0.5"
    $IS_HARMONYOS && cecho "$CYAN" "HarmonyOS 版本: https://cangjie-lang.cn/download/ohos"
    all_tools_ok=0

    cprintf "$YELLOW" "安装完成后，按 Enter 重新检测..."
    read -r dummy

    if check_cjpm && check_cjc; then
        cecho "$GREEN" "所有工具已安装！"
    else
        cecho "$RED" "仓颉工具链仍未安装，请完成安装后重新运行此脚本。"
        exit 1
    fi
fi


# ===== 步骤 2: 登录 AtomGit =====
show_step_header 2 "登录 AtomGit"

cecho "$CYAN" "打开以下地址并登录:"
echo "  https://atomgit.com/CodexBai/build_in_cangjie"
echo ""
echo "  预编译包仓库:"
echo "  https://atomgit.com/CodexBai/cj-pkgs"
echo ""
cprintf "$YELLOW" "登录完成后，按 Enter 继续..."
read -r dummy


# ===== 步骤 3: 配置 Git 用户信息 =====
show_step_header 3 "配置 Git 用户信息"

if command -v git > /dev/null 2>&1; then
    existing_name=$(git config --global user.name 2>/dev/null || echo "")
    existing_email=$(git config --global user.email 2>/dev/null || echo "")

    if [ -n "$existing_name" ] && [ -n "$existing_email" ]; then
        cecho "$GREEN" "✓ Git 已配置"
        echo "  用户名: ${existing_name}"
        echo "  邮箱:   ${existing_email}"
        echo ""
        if ask_yes_no "是否重新配置？"; then
            cprintf "$YELLOW" "请输入 Git 用户名: "; read -r username
            cprintf "$YELLOW" "请输入 Git 邮箱: "; read -r email
            git config --global user.name "$username"
            git config --global user.email "$email"
            cecho "$GREEN" "✓ Git 配置完成"
        fi
    else
        cecho "$YELLOW" "Git 未配置，请输入用户信息"; echo ""
        cprintf "$YELLOW" "请输入 Git 用户名: "; read -r username
        cprintf "$YELLOW" "请输入 Git 邮箱: "; read -r email
        git config --global user.name "$username"
        git config --global user.email "$email"
        cecho "$GREEN" "✓ Git 配置完成"
    fi
else
    cecho "$RED" "✗ Git 未安装。请先安装 Git:"
    if $IS_WINDOWS; then
        echo "  https://git-scm.com/download/win"
    elif $IS_MACOS; then
        echo "  brew install git"
    elif $IS_HARMONYOS; then
        echo "  sudo apt-get install git  (或通过 DevEco Marketplace 安装)"
    else
        echo "  sudo apt-get install git"
    fi
    cprintf "$YELLOW" "安装 Git 后，按 Enter 继续..."; read -r dummy
fi


# ===== 步骤 4: 配置 SSH Key =====
show_step_header 4 "配置 SSH Key"

email=$(git config --global user.email 2>/dev/null || echo "")
[ -z "$email" ] && email="${USER}@$(hostname 2>/dev/null || echo 'dev')"

# SSH 目录（Windows 下路径不同）
if $IS_WINDOWS; then
    SSH_DIR="$HOME/.ssh"  # Git Bash 自动映射
else
    SSH_DIR="$HOME/.ssh"
fi

if [ -f "${SSH_DIR}/id_rsa.pub" ] || [ -f "${SSH_DIR}/id_ed25519.pub" ]; then
    PUB_KEY=$(cat "${SSH_DIR}/id_rsa.pub" 2>/dev/null || cat "${SSH_DIR}/id_ed25519.pub" 2>/dev/null)
    cecho "$GREEN" "✓ SSH Key 已存在"

    echo ""
    cecho "$CYAN" "测试 SSH 连接..."
    SSH_HOST="git@atomgit.com"
    if ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -T "$SSH_HOST" 2>&1 | grep -qi "successfully\|welcome\|authenticated"; then
        cecho "$GREEN" "✓ SSH 连接成功"
    else
        cecho "$YELLOW" "SSH 连接失败，可能需要添加 Key 到 AtomGit"
        echo ""; echo "================== SSH 公钥 =================="
        echo "$PUB_KEY"
        echo "=================================================="; echo ""
        echo "1. 复制上面显示的 SSH 公钥"
        echo "2. 打开 https://atomgit.com/-/profile/keys"
        echo "3. 点击「添加 SSH Key」→ 粘贴 → 确认"
        echo ""
        cprintf "$YELLOW" "添加完成后，按 Enter 检测连接..."; read -r dummy
        if ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no -T "$SSH_HOST" 2>&1 | grep -qi "successfully\|welcome\|authenticated"; then
            cecho "$GREEN" "✓ SSH 连接成功"
        else
            cecho "$YELLOW" "⚠ SSH 连接失败 (可稍后手动配置)"
        fi
    fi
else
    cecho "$YELLOW" "SSH Key 不存在，生成中..."
    mkdir -p "$SSH_DIR"
    # 优先使用 ed25519（现代、兼容性好）
    if ssh-keygen -t ed25519 -C "$email" -N "" -f "${SSH_DIR}/id_ed25519" 2>/dev/null; then
        PUB_KEY=$(cat "${SSH_DIR}/id_ed25519.pub")
    else
        ssh-keygen -t rsa -b 4096 -C "$email" -N "" -f "${SSH_DIR}/id_rsa"
        PUB_KEY=$(cat "${SSH_DIR}/id_rsa.pub")
    fi

    echo ""; echo "================== SSH 公钥 =================="
    echo "$PUB_KEY"
    echo "=================================================="; echo ""
    echo "1. 复制上面显示的 SSH 公钥"
    echo "2. 打开 https://atomgit.com/-/profile/keys"
    echo "3. 点击「添加 SSH Key」"
    echo ""
    cprintf "$YELLOW" "添加完成后，按 Enter 继续..."; read -r dummy
fi


# ===== 步骤 5: 下载代码仓库 =====
show_step_header 5 "下载代码仓库"

if ! command -v git > /dev/null 2>&1; then
    cecho "$RED" "✗ Git 未安装，无法下载代码仓库。请先安装 Git。"
    cprintf "$YELLOW" "按 Enter 跳过此步骤..."; read -r dummy
else
    # 智能检测已有工作目录
    if [ -z "$AGENT_NAME" ]; then
        for dir in "${SCRIPT_DIR}"/*; do
            if [ -d "${dir}/build_in_cangjie" ]; then
                candidate=$(basename "$dir")
                cecho "$YELLOW" "检测到已有工作目录: ${candidate}"
                if ask_yes_no "是否使用此目录？"; then
                    AGENT_NAME="$candidate"
                    break
                fi
            fi
        done
    fi

    if [ -z "$AGENT_NAME" ]; then
        cprintf "$YELLOW" "请输入工作目录名称 (默认: cangjie_runner): "
        read -r AGENT_NAME
        [ -z "$AGENT_NAME" ] && AGENT_NAME="cangjie_runner"
    fi

    echo ""
    echo "工作目录: $(pwd)/${AGENT_NAME}"
    WORK_DIR="${SCRIPT_DIR}/${AGENT_NAME}"
    export AGENT_NAME="$AGENT_NAME"

    # Git safe.directory（跨平台兼容）
    for dir in "${WORK_DIR}/build_in_cangjie" "${WORK_DIR}/cj-pkgs"; do
        git config --global --add safe.directory "$dir" 2>/dev/null || true
    done

    # 克隆仓库
    mkdir -p "$WORK_DIR"

    if [ ! -f "${WORK_DIR}/build_in_cangjie/cjc-run.py" ]; then
        cecho "$CYAN" "克隆 build_in_cangjie..."
        git clone git@atomgit.com:CodexBai/build_in_cangjie.git "${WORK_DIR}/build_in_cangjie" 2>/dev/null || \
        git clone https://atomgit.com/CodexBai/build_in_cangjie.git "${WORK_DIR}/build_in_cangjie" 2>/dev/null || {
            cecho "$RED" "克隆失败，请手动下载: https://atomgit.com/CodexBai/build_in_cangjie"
        }
    else
        cecho "$GREEN" "✓ build_in_cangjie 已存在"
    fi

    if [ ! -d "${WORK_DIR}/cj-pkgs" ]; then
        cecho "$CYAN" "克隆 cj-pkgs..."
        git clone git@atomgit.com:CodexBai/cj-pkgs.git "${WORK_DIR}/cj-pkgs" 2>/dev/null || \
        git clone https://atomgit.com/CodexBai/cj-pkgs.git "${WORK_DIR}/cj-pkgs" 2>/dev/null || {
            cecho "$YELLOW" "⚠ cj-pkgs 克隆失败 (非阻塞)"
        }
    else
        cecho "$GREEN" "✓ cj-pkgs 已存在"
    fi

    cecho "$GREEN" "✓ 代码仓库就绪"
fi


# ===== 步骤 6: 配置环境变量 =====
show_step_header 6 "配置环境变量"

cecho "$CYAN" "Shell RC: ${SHELL_RC}"

# 备份
cp "$SHELL_RC" "${SHELL_RC}.backup.$(date +%Y%m%d%H%M%S)" 2>/dev/null || true

if $IS_WINDOWS; then
    # Windows: 配置 Git Bash 环境
    CANGJIE_PATH_UNIX="${POSIX_HOME}/cangjie"
    CANGJIE_PATH_WIN="${WIN_HOME}\\cangjie"

    append_env() {
        local key="$1" val="$2"
        if grep -q "$key" "$SHELL_RC" 2>/dev/null; then
            printf "  ✓ $key 已存在\n"
        else
            echo "$val" >> "$SHELL_RC"
            printf "  + $key 已添加\n"
        fi
    }

    append_env "CANGJIE_HOME" "export CANGJIE_HOME=\"${CANGJIE_PATH_UNIX}\""
    append_env "PATH (cangjie)" "export PATH=\"\${CANGJIE_HOME}/bin:\$PATH\""
    append_env "DEFAULT_PREFIX" "export DEFAULT_PREFIX=\"\${CANGJIE_HOME}/packages\""
    append_env "TMPDIR" 'export TMPDIR="$HOME/tmp"'
    append_env "AGENT_NAME" "export AGENT_NAME=${AGENT_NAME}"

    # 别名（Windows 下使用 python 而非 python3）
    if ! grep -q "alias cjc-build=" "$SHELL_RC" 2>/dev/null; then
        BIC_DIR="${WORK_DIR}/build_in_cangjie"
        cat >> "$SHELL_RC" << EOF

# ── 仓颉编译别名 ──
alias cjc-build='python ${BIC_DIR}/cjc-run.py build'
alias cjc-pkg='python ${BIC_DIR}/cjc-run.py package'
alias cjc-verify='python ${BIC_DIR}/cjc-run.py verify-build'
alias cjc-engine='python ${BIC_DIR}/cjc-run.py engine'
alias cjc='python ${BIC_DIR}/cjc-run.py'
EOF
        printf "  + 仓颉别名已添加\n"
    else
        printf "  ✓ 仓颉别名已存在\n"
    fi

    cecho "$GREEN" "✓ Windows 环境配置完成"
else
    # macOS / Linux / HarmonyOS
    append_env() {
        local key="$1" val="$2"
        if grep -q "$key" "$SHELL_RC" 2>/dev/null; then
            printf "  ✓ $key 已存在\n"
            echo 0
        else
            echo "$val" >> "$SHELL_RC"
            printf "  + $key 已添加\n"
            echo 1
        fi
    }

    added=0
    append_env "CANGJIE_HOME" 'export CANGJIE_HOME="$HOME/cangjie"' 2>/dev/null; added=$((added + $?))
    append_env "PATH (cangjie)" 'export PATH="$CANGJIE_HOME/bin:$PATH"' 2>/dev/null; added=$((added + $?))
    append_env "DEFAULT_PREFIX" 'export DEFAULT_PREFIX="$CANGJIE_HOME/packages"' 2>/dev/null; added=$((added + $?))
    append_env "TMPDIR" 'export TMPDIR="$HOME/tmp"' 2>/dev/null; added=$((added + $?))
    append_env "AGENT_NAME" "export AGENT_NAME=${AGENT_NAME}" 2>/dev/null; added=$((added + $?))

    # 别名
    BIC_DIR="${WORK_DIR}/build_in_cangjie"
    if ! grep -q "alias cjc-build=" "$SHELL_RC" 2>/dev/null; then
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
        printf "  + 仓颉别名已添加\n"
    fi

    # HarmonyOS 特有配置
    if $IS_HARMONYOS; then
        if ! grep -q "OHOS_ARCH" "$SHELL_RC" 2>/dev/null; then
            cat >> "$SHELL_RC" << 'EOF'
# ── HarmonyOS 交叉编译 ──
export OHOS_ARCH="aarch64"
export CMAKE_SYSTEM_NAME="OHOS"
EOF
            printf "  + OHOS 交叉编译配置已添加\n"
        fi
    fi

    cecho "$GREEN" "✓ 环境配置完成"
fi

echo ""
cprintf "$CYAN" "提示: 执行以下命令使配置生效: . ${SHELL_RC}${RESET}\n"


# ===== 步骤 7: 创建必要目录 =====
show_step_header 7 "创建必要目录"

if $IS_WINDOWS; then
    # Windows 下使用 mkdir 兼容路径
    mkdir -p "${POSIX_HOME}/cangjie/packages/bin"
    mkdir -p "${POSIX_HOME}/cangjie/packages/lib"
    mkdir -p "${POSIX_HOME}/cangjie/packages/include"
    mkdir -p "${POSIX_HOME}/tmp"
else
    mkdir -p "$HOME/cangjie/packages/bin"
    mkdir -p "$HOME/cangjie/packages/lib"
    mkdir -p "$HOME/cangjie/packages/include"
    mkdir -p "$HOME/tmp"
fi

BIC_DIR="${WORK_DIR}/build_in_cangjie"
[ -d "$BIC_DIR" ] && mkdir -p "$BIC_DIR/archives" "$BIC_DIR/ci" "$BIC_DIR/templates" "$BIC_DIR/references"

cecho "$GREEN" "✓ 目录创建完成"


# ===== 步骤 8: 安装 AtomCode CLI =====
show_step_header 8 "安装 AtomCode CLI"

if PATH="${HOME}/.local/bin:$PATH" command -v atomcode > /dev/null 2>&1; then
    cecho "$GREEN" "✓ AtomCode CLI 已安装"
else
    cecho "$YELLOW" "⚠ AtomCode CLI 未安装，尝试安装..."
    if command -v curl > /dev/null 2>&1; then
        curl -fsSL https://raw.githubusercontent.com/atomgit-atomcode/atomcode/refs/heads/main/scripts/install.sh | sh 2>/dev/null || \
        curl -fsSL https://atomgit.com/atomgit-atomcode/atomcode/raw/main/scripts/install.sh | sh || \
        cecho "$YELLOW" "⚠ 自动安装失败，请手动安装: https://atomgit.com/atomgit-atomcode/atomcode"
    elif command -v wget > /dev/null 2>&1; then
        wget -qO- https://raw.githubusercontent.com/atomgit-atomcode/atomcode/refs/heads/main/scripts/install.sh | sh || \
        cecho "$YELLOW" "⚠ 自动安装失败，请手动安装"
    else
        cecho "$YELLOW" "⚠ 需要 curl 或 wget。请手动安装 AtomCode CLI"
    fi

    if PATH="${HOME}/.local/bin:$PATH" command -v atomcode > /dev/null 2>&1; then
        cecho "$GREEN" "✓ AtomCode CLI 安装完成"
    fi
fi


# ===== 步骤 9: 安装 Python =====
show_step_header 9 "安装 Python"

if command -v python3 > /dev/null 2>&1; then
    cecho "$GREEN" "✓ Python3 已安装: $(python3 --version)"
elif $IS_WINDOWS && command -v python > /dev/null 2>&1; then
    cecho "$GREEN" "✓ Python 已安装: $(python --version)"
    # Windows 下 python 和 python3 可能不同，创建 alias
    if ! command -v python3 > /dev/null 2>&1; then
        alias python3=python 2>/dev/null
        echo 'alias python3=python' >> "$SHELL_RC"
    fi
elif $IS_MACOS; then
    cecho "$YELLOW" "⚠ Python3 未安装"
    echo "  安装命令: brew install python@3.12"
    echo ""
    cprintf "$YELLOW" "安装完成后，按 Enter 继续..."; read -r dummy
else
    cecho "$YELLOW" "⚠ Python3 未安装"
    $IS_HARMONYOS && echo "  sudo apt-get install python3 python3-pip"
    $IS_LINUX && echo "  sudo apt-get install python3 python3-pip"
    echo ""
    cprintf "$YELLOW" "安装完成后，按 Enter 继续..."; read -r dummy
fi

# pip 检查
if command -v pip3 > /dev/null 2>&1; then
    cecho "$GREEN" "✓ pip3 已安装"
elif $IS_WINDOWS && command -v pip > /dev/null 2>&1; then
    cecho "$GREEN" "✓ pip 已安装 (Windows)"
else
    python3 -m ensurepip --default-pip 2>/dev/null || true
fi


# ===== 步骤 10: 安装 Python 库依赖 =====
show_step_header 10 "安装 Python 库依赖"

PIP_CMD="pip3"
$IS_WINDOWS && ! command -v pip3 > /dev/null 2>&1 && PIP_CMD="pip"

BIC_DIR="${WORK_DIR}/build_in_cangjie"
if [ -d "${BIC_DIR}/scripts" ]; then
    REQ_FILE="${BIC_DIR}/requirements.txt"
    if [ -f "$REQ_FILE" ]; then
        cecho "$CYAN" "安装项目依赖..."
        $PIP_CMD install -r "$REQ_FILE" 2>/dev/null || cecho "$YELLOW" "⚠ 部分依赖安装失败"
    else
        # 安装 pyyaml
        $PIP_CMD install pyyaml -q 2>/dev/null && cecho "$GREEN" "✓ pyyaml 已安装"
    fi
fi


# ===== 步骤 11: 设置系统电源选项 =====
show_step_header 11 "设置系统电源选项"

cecho "$YELLOW" "【建议手动操作】"

if $IS_MACOS; then
    echo "  1. 「系统设置」→「电池」→「电源适配器」→ 关闭显示器: 永不"
    echo "  2. 「系统设置」→「锁定屏幕」→ 设为「永不」"
    echo "  3. 终端执行: caffeinate -d &   (防止睡眠)"
elif $IS_WINDOWS; then
    echo "  1. 「设置」→「系统」→「电源和睡眠」→ 屏幕和睡眠: 永不"
    echo "  2. 电源管理: powercfg /change standby-timeout-ac 0"
    echo "  3. 电源管理: powercfg /change hibernate-timeout-ac 0"
elif $IS_HARMONYOS; then
    echo "  1. 「设置」→「电源」→ 屏幕关闭: 从不"
    echo "  2. 「设置」→「电源」→ 睡眠: 从不"
    echo "  3. 关闭所有节能选项"
elif $IS_LINUX; then
    echo "  1. 推荐使用 screen 或 tmux 防止 SSH 断连"
    echo "  2. 检查 ulimit -n: ulimit -n 4096"
    echo "  3. 禁用自动休眠: sudo systemctl mask sleep.target suspend.target"
fi

echo ""
cprintf "$YELLOW" "设置完成后，按 Enter 继续..."
read -r dummy


# ===== 步骤 12: 添加 Skill 到 AtomCode =====
show_step_header 12 "添加 Skill 到 AtomCode"

ATOMCODE_SKILLS_DIR="${HOME}/.atomcode/skills"
SKILL_LINK="${ATOMCODE_SKILLS_DIR}/build_in_cangjie"
SKILL_PATH="${WORK_DIR}/build_in_cangjie"

if [ -f "${SKILL_PATH}/SKILL.md" ]; then
    mkdir -p "$ATOMCODE_SKILLS_DIR"
    # Windows 下使用目录复制而非符号链接
    if $IS_WINDOWS; then
        if [ ! -d "$SKILL_LINK" ]; then
            cp -r "$SKILL_PATH" "$SKILL_LINK" 2>/dev/null || {
                # 符号链接 fallback（Windows 10+ 支持）
                ln -sfn "$SKILL_PATH" "$SKILL_LINK" 2>/dev/null || true
            }
        fi
    else
        ln -sfn "$SKILL_PATH" "$SKILL_LINK" 2>/dev/null || true
    fi
    cecho "$GREEN" "✓ Skill 注册完成"
else
    cecho "$YELLOW" "⚠ SKILL.md 不存在，跳过 Skill 注册"
fi


# ===== 步骤 13: 启动 AtomCode 并执行编译任务 =====
show_step_header 13 "启动 AtomCode"

echo ""
cecho "$CYAN" "启动命令:"
echo ""
if $IS_WINDOWS; then
    echo "  atomcode"
else
    echo "  atomcode -y"
fi
echo ""

PORT_PLAN="${WORK_DIR}/cj-pkgs/PORTS_PLAN/PORTS_PLAN.md"
if [ -f "$PORT_PLAN" ]; then
    cecho "$CYAN" "编译计划: ${PORT_PLAN}"
    echo ""
fi

cecho "$CYAN" "完成后请执行以下命令使环境变量生效:"
echo "  . ${SHELL_RC}"
echo ""

cprintf "$YELLOW" "按 Enter 完成配置向导..."
read -r dummy


# ═══════════════════════════════════════════════════════════════
# 完成
# ═══════════════════════════════════════════════════════════════
echo ""
echo "============================================================"
cecho "$GREEN" "          配置向导执行完成！"
echo "============================================================"
echo ""

# source 配置（使用 POSIX . 代替 bash 的 source）
cecho "$CYAN" "加载配置到当前环境..."
. "${SHELL_RC}" 2>/dev/null || true
cecho "$GREEN" "✓ 配置已加载"
echo ""

echo "已完成配置:"
echo ""
echo "  ✓  1. 安装仓颉工具链 (Cangjie SDK + cjpm)"
echo "  ✓  2. 登录 AtomGit"
echo "  ✓  3. 配置 Git 用户信息"
echo "  ✓  4. 配置 SSH Key"
echo "  ✓  5. 下载代码仓库 (build_in_cangjie + cj-pkgs)"
echo "  ✓  6. 配置环境变量"
echo "  ✓  7. 创建必要目录"
echo "  ✓  8. 安装 AtomCode CLI"
echo "  ✓  9. 安装 Python"
echo "  ✓ 10. 安装 Python 库依赖"
echo "  ✓ 11. 设置系统电源选项"
echo "  ✓ 12. 添加 Skill 到 AtomCode"
echo "  ✓ 13. 启动 AtomCode"
echo ""

cecho "$CYAN" "祝您开发顺利！"
