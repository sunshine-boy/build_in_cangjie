# setup_atomcode.ps1 — build_in_cangjie AtomCode Windows PowerShell 安装向导
# =================================================================
# 用法: powershell -ExecutionPolicy Bypass -File setup_atomcode.ps1

$ErrorActionPreference = "Stop"

$RED = "Red"
$GREEN = "Green"
$YELLOW = "Yellow"
$BLUE = "Cyan"

function Log-Info  { Write-Host "[INFO]  $args" -ForegroundColor $BLUE }
function Log-Ok    { Write-Host "[OK]    $args" -ForegroundColor $GREEN }
function Log-Warn  { Write-Host "[WARN]  $args" -ForegroundColor $YELLOW }
function Log-Error { Write-Host "[ERROR] $args" -ForegroundColor $RED }

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $ScriptDir
Set-Location $ProjectDir

# ================================================================
# Step 1: 工作目录检测
# ================================================================
Write-Host "`n========================================"  -F $GREEN
Write-Host "  Step 1/7: 工作目录检测" -F $GREEN
Write-Host "========================================"  -F $GREEN

if (-not (Test-Path "cjc-run.py")) {
    Log-Error "未在 build_in_cangjie 根目录下运行"
    exit 1
}
Log-Ok "目录: $ProjectDir"

# ================================================================
# Step 2: 工具链检测
# ================================================================
Write-Host "`n========================================"  -F $GREEN
Write-Host "  Step 2/7: 工具链检测" -F $GREEN
Write-Host "========================================"  -F $GREEN

# Python
try {
    $pyVer = python3 --version 2>&1
    Log-Ok "Python: $pyVer"
} catch {
    try {
        $pyVer = python --version 2>&1
        Log-Ok "Python: $pyVer"
    } catch {
        Log-Error "Python 未安装"
        exit 1
    }
}

# 仓颉编译器
try {
    $cjVer = cjpm --version 2>&1 | Select-Object -First 1
    Log-Ok "仓颉: $cjVer"
} catch {
    Log-Warn "cjpm 未检测到 (编译功能可能受限)"
}

# Git
try {
    $gitVer = git --version 2>&1
    Log-Ok "Git: $gitVer"
} catch {
    Log-Error "Git 未安装"
    exit 1
}

# ================================================================
# Step 3: Git 用户信息
# ================================================================
Write-Host "`n========================================"  -F $GREEN
Write-Host "  Step 3/7: Git 用户信息" -F $GREEN
Write-Host "========================================"  -F $GREEN

$gitName = git config --global user.name 2>$null
$gitEmail = git config --global user.email 2>$null

if (-not $gitName -or -not $gitEmail) {
    Log-Warn "Git 用户信息未配置"
    $gitName = Read-Host "  输入 Git 用户名"
    $gitEmail = Read-Host "  输入 Git 邮箱"
    git config --global user.name "$gitName"
    git config --global user.email "$gitEmail"
    Log-Ok "已配置"
} else {
    Log-Ok "Git: $gitName <$gitEmail>"
}

# ================================================================
# Step 4: Python 依赖
# ================================================================
Write-Host "`n========================================"  -F $GREEN
Write-Host "  Step 4/7: Python 依赖" -F $GREEN
Write-Host "========================================"  -F $GREEN

try {
    python3 -c "import yaml" 2>$null
    Log-Ok "pyyaml: 已安装"
} catch {
    Log-Info "安装 pyyaml..."
    pip3 install pyyaml -q
    Log-Ok "pyyaml: 安装完成"
}

# ================================================================
# Step 5: AtomCode CLI 检测
# ================================================================
Write-Host "`n========================================"  -F $GREEN
Write-Host "  Step 5/7: AtomCode CLI" -F $GREEN
Write-Host "========================================"  -F $GREEN

$atomFound = $false
foreach ($cmd in @("atomcode", "atom", "atom-code")) {
    try {
        $null = Get-Command $cmd -ErrorAction Stop
        Log-Ok "AtomCode CLI: $cmd"
        $atomFound = $true
        break
    } catch {}
}

if (-not $atomFound) {
    Log-Warn "AtomCode CLI 未检测到"
    Log-Info "可通过以下方式安装:"
    Log-Info "  npm install -g atomcode"
}

# ================================================================
# Step 6: Skill 注册
# ================================================================
Write-Host "`n========================================"  -F $GREEN
Write-Host "  Step 6/7: Skill 注册" -F $GREEN
Write-Host "========================================"  -F $GREEN

$skillsDir = "$env:USERPROFILE\.atomcode\skills\build_in_cangjie"
New-Item -ItemType Directory -Force -Path $skillsDir | Out-Null

Copy-Item "SKILL.md" -Destination $skillsDir -Force
Log-Ok "SKILL.md → $skillsDir"

Copy-Item ".atomcode\skill.yaml" -Destination $skillsDir -Force
Log-Ok "skill.yaml → $skillsDir"

Copy-Item ".atomcode\config.json" -Destination $skillsDir -Force
Log-Ok "config.json → $skillsDir"

# ================================================================
# Step 7: .env 与环境变量
# ================================================================
Write-Host "`n========================================"  -F $GREEN
Write-Host "  Step 7/7: 环境配置" -F $GREEN
Write-Host "========================================"  -F $GREEN

if (-not (Test-Path ".env")) {
    Log-Info "创建 .env 模板..."
    @"
# build_in_cangjie 环境变量配置
DEEPSEEK_API_KEY=
OPENAI_API_KEY=
ZHIPUAI_API_KEY=
ARK_API_KEY=
API_MODEL=deepseek:deepseek-chat
"@ | Out-File -FilePath ".env" -Encoding UTF8
    Log-Ok ".env 模板已创建"
    Log-Warn "请编辑 .env 填入 API Key"
} else {
    Log-Ok ".env 已存在"
}

# 验证 CLI
try {
    python3 cjc-run.py --help 2>&1 | Out-Null
    Log-Ok "cjc-run.py CLI 可用"
} catch {
    Log-Error "cjc-run.py 执行失败"
}

# ================================================================
# 完成
# ================================================================
Write-Host @"

╔══════════════════════════════════════════════════════╗
║  build_in_cangjie + AtomCode (Windows) 集成完成      ║
╠══════════════════════════════════════════════════════╣
║                                                      ║
║  快速开始:                                           ║
║    python cjc-run.py --help                          ║
║    python cjc-run.py init my/project 1.0.0           ║
║    python cjc-run.py platform all                    ║
║                                                      ║
║  注意: 请先编辑 .env 填入 API Key                    ║
╚══════════════════════════════════════════════════════╝

"@ -F $GREEN
