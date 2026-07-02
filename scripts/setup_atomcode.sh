#!/bin/bash
# setup_atomcode.sh — build_in_cangjie AtomCode 集成安装向导
# =================================================================
# 参考 build_in_harmonyos 的 setup_wizard.sh 设计
# 在 AtomCode 环境中完成: 工具链检测 → Git 配置 → Python 依赖 → 
# AtomCode CLI 安装 → Skill 注册 → 环境验证
#
# 用法: chmod +x setup_atomcode.sh && ./setup_atomcode.sh

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC}  $1"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}    $1"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
log_step()  { echo ""; echo -e "${GREEN}========================================${NC}"; echo -e "${GREEN}  $1${NC}"; echo -e "${GREEN}========================================${NC}"; }

# ================================================================
# Step 1: 检测工作目录
# ================================================================
log_step "Step 1/8: 工作目录检测"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_NAME="build_in_cangjie"

if [ ! -f "$SCRIPT_DIR/cjc-run.py" ]; then
    log_error "未在 build_in_cangjie 根目录下运行"
    log_error "请 cd 到项目根目录后执行: ./scripts/setup_atomcode.sh"
    exit 1
fi

log_info "项目目录: $SCRIPT_DIR"
log_ok   "目录验证通过"

# ================================================================
# Step 2: 检测工具链
# ================================================================
log_step "Step 2/8: 工具链检测"

MISSING=0

# Python
if command -v python3 &>/dev/null; then
    PY_VER=$(python3 --version 2>&1)
    log_ok "Python: $PY_VER"
else
    log_error "Python3 未安装"
    MISSING=1
fi

# 仓颉编译器
if command -v cjpm &>/dev/null; then
    CJ_VER=$(cjpm --version 2>&1 | head -1)
    log_ok "仓颉: $CJ_VER"
else
    log_warn "cjpm 未检测到 (编译功能可能受限)"
fi

# Git
if command -v git &>/dev/null; then
    log_ok "Git: $(git --version 2>&1)"
else
    log_error "Git 未安装"
    MISSING=1
fi

# ripgrep (可选，性能加速)
if command -v rg &>/dev/null; then
    log_ok "ripgrep: 已安装 (性能加速)"
else
    log_warn "ripgrep 未安装 (推荐安装以加速搜索)"
fi

if [ $MISSING -eq 1 ]; then
    log_error "必要工具缺失，请安装后重试"
    exit 1
fi

# ================================================================
# Step 3: Git 用户信息检测
# ================================================================
log_step "Step 3/8: Git 用户信息"

GIT_NAME=$(git config --global user.name 2>/dev/null || echo "")
GIT_EMAIL=$(git config --global user.email 2>/dev/null || echo "")

if [ -z "$GIT_NAME" ] || [ -z "$GIT_EMAIL" ]; then
    log_warn "Git 用户信息未配置"
    read -p "  输入 Git 用户名: " GIT_NAME
    read -p "  输入 Git 邮箱: " GIT_EMAIL
    git config --global user.name "$GIT_NAME"
    git config --global user.email "$GIT_EMAIL"
    log_ok "Git 用户信息已配置"
else
    log_ok "Git: $GIT_NAME <$GIT_EMAIL>"
fi

# ================================================================
# Step 4: Python 依赖安装
# ================================================================
log_step "Step 4/8: Python 依赖"

if python3 -c "import yaml" 2>/dev/null; then
    log_ok "pyyaml: 已安装"
else
    log_info "安装 pyyaml..."
    pip3 install pyyaml -q && log_ok "pyyaml: 安装完成" || {
        log_error "pyyaml 安装失败"
        exit 1
    }
fi

# ================================================================
# Step 5: AtomCode CLI 检测
# ================================================================
log_step "Step 5/8: AtomCode CLI"

ATOMCODE_CMD=""

# 尝试多种可能的 AtomCode CLI 命令名
for cmd in atomcode atom atom-code; do
    if command -v $cmd &>/dev/null; then
        ATOMCODE_CMD=$cmd
        break
    fi
done

if [ -n "$ATOMCODE_CMD" ]; then
    log_ok "AtomCode CLI: $ATOMCODE_CMD"
else
    log_warn "AtomCode CLI 未检测到"
    log_info "可通过以下方式安装:"
    log_info "  npm install -g atomcode        # npm 全局安装"
    log_info "  curl -fsSL https://atomcode.ai/install | bash  # 一键安装"
    echo ""
    read -p "  是否继续 (跳过 AtomCode CLI 安装)? [Y/n]: " CONTINUE
    CONTINUE=${CONTINUE:-Y}
    if [ "$CONTINUE" != "Y" ] && [ "$CONTINUE" != "y" ]; then
        exit 0
    fi
fi

# ================================================================
# Step 6: AtomCode Skill 注册
# ================================================================
log_step "Step 6/8: Skill 注册"

# 创建 AtomCode Skills 目录
SKILLS_DIR="${HOME}/.atomcode/skills/build_in_cangjie"
mkdir -p "$SKILLS_DIR"

# 复制 SKILL.md 到 AtomCode Skills 目录
cp "$SCRIPT_DIR/SKILL.md" "$SKILLS_DIR/"
log_ok "SKILL.md → $SKILLS_DIR"

# 复制技能清单
cp "$SCRIPT_DIR/.atomcode/skill.yaml" "$SKILLS_DIR/"
log_ok "skill.yaml → $SKILLS_DIR"

# 复制 AtomCode 配置
cp "$SCRIPT_DIR/.atomcode/config.json" "$SKILLS_DIR/"
log_ok "config.json → $SKILLS_DIR"

# 添加 PATH 别名 (可选)
SHELL_RC=""
if [ -f "$HOME/.zshrc" ]; then
    SHELL_RC="$HOME/.zshrc"
elif [ -f "$HOME/.bashrc" ]; then
    SHELL_RC="$HOME/.bashrc"
fi

if [ -n "$SHELL_RC" ]; then
    if ! grep -q "cjc-run" "$SHELL_RC" 2>/dev/null; then
        echo "" >> "$SHELL_RC"
        echo "# build_in_cangjie — AtomCode integration" >> "$SHELL_RC"
        echo "alias cjc-build='python3 $SCRIPT_DIR/cjc-run.py'" >> "$SHELL_RC"
        log_ok "别名已添加到 $SHELL_RC"
    fi
fi

# ================================================================
# Step 7: 环境验证
# ================================================================
log_step "Step 7/8: 环境验证"

# 验证 CLI 可用
if python3 "$SCRIPT_DIR/cjc-run.py" --help &>/dev/null; then
    log_ok "cjc-run.py CLI 可用"
else
    log_error "cjc-run.py 执行失败"
    exit 1
fi

# 验证知识图谱
if [ -f "$SCRIPT_DIR/knowledge/graph/index.tsv" ]; then
    ENTRIES=$(wc -l < "$SCRIPT_DIR/knowledge/graph/index.tsv")
    ENTRIES=$((ENTRIES - 1))  # 减去表头
    log_ok "知识图谱: $ENTRIES 条错误模式"
else
    log_error "知识图谱索引缺失"
fi

# 验证预扫描规则
if [ -f "$SCRIPT_DIR/knowledge/graph/pre-scan-rules.yaml" ]; then
    log_ok "预扫描规则: 已就绪"
fi

# ================================================================
# Step 8: 环境变量与最终提示
# ================================================================
log_step "Step 8/8: 环境变量配置"

# 检测并提示 LLM API 配置
ENV_FILE="$SCRIPT_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
    log_info "创建 .env 模板..."
    cat > "$ENV_FILE" << 'EOF'
# build_in_cangjie 环境变量配置
# 至少配置一个 LLM API Key

# DeepSeek (推荐)
DEEPSEEK_API_KEY=
DEEPSEEK_BASE_URL=https://api.deepseek.com

# OpenAI
OPENAI_API_KEY=

# 智谱 AI
ZHIPUAI_API_KEY=

# 火山方舟
ARK_API_KEY=

# 默认模型配置
API_MODEL=deepseek:deepseek-chat
EOF
    log_ok ".env 模板已创建: $ENV_FILE"
    log_warn "请编辑 .env 填入你的 API Key"
else
    log_ok ".env 已存在"
fi

# ================================================================
# 安装完成
# ================================================================
echo ""
echo "╔══════════════════════════════════════════════════════╗"
echo "║  build_in_cangjie + AtomCode 集成完成               ║"
echo "╠══════════════════════════════════════════════════════╣"
echo "║                                                      ║"
echo "║  ✅ 工具链检测   ✅ Git 配置     ✅ Python 依赖      ║"
echo "║  ✅ Skill 注册   ✅ 环境验证     ✅ .env 配置        ║"
echo "║                                                      ║"
echo "║  快速开始:                                           ║"
echo "║    python3 cjc-run.py --help                         ║"
echo "║    python3 cjc-run.py init my/project 1.0.0          ║"
echo "║    python3 cjc-run.py platform all                   ║"
echo "║    python3 cjc-run.py graph list                     ║"
echo "║                                                      ║"
echo "║  AtomCode 中使用:                                    ║"
echo "║    在 AtomCode 对话中输入:                            ║"
echo "║    > 帮我构建仓颉项目 example/hello-cangjie          ║"
echo "║    > 分析构建错误并修复                              ║"
echo "║                                                      ║"
echo "║  注意: 请先编辑 .env 填入 API Key                    ║"
echo "╚══════════════════════════════════════════════════════╝"
echo ""
