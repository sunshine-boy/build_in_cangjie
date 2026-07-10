"""
cjc/installer.py - 自托管预编译包安装器 (v2)
==============================================
从 cj-pkgs 仓库下载预编译包并安装到本地。

增强项 (v2):
  - 多源下载: 本地 cj-pkgs 目录 → Git Releases → AtomGit API
  - 平台自动检测: macOS/Linux/Windows/HarmonyOS
  - SHA256 校验: 自动验证包完整性
  - 安装后 PATH 提示: 自动识别需要添加到 PATH 的目录
"""

import os
import sys
import json
import shutil
import tarfile
import tempfile

from .utils import print_status, format_step, timestamp
from .http import http_get
from .cmd import run_cmd
from .security import _safe_extractall

# 下载源优先级
_DOWNLOAD_SOURCES = {
    "local": "本地 CANGJIE_PACKAGES_DIR 或 cj-pkgs/packages/",
    "atomgit": "AtomGit Releases (atomgit.com/CodexBai/cj-pkgs)",
}

_CJ_PKGS_REPO = "https://atomgit.com/CodexBai/cj-pkgs"


def _detect_platform():
    """检测当前平台"""
    plat = sys.platform
    if plat == "darwin":
        return "macos"
    elif plat == "win32":
        return "windows"
    elif os.path.exists("/system/lib64/libcangjie_runtime.z.so"):
        return "harmonyos"
    return "linux"


def _detect_arch():
    """检测架构"""
    import platform
    m = platform.machine()
    return {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(m, m)


def _find_local_pkgs():
    """查找本地预编译包目录
    优先级: CANGJIE_PACKAGES_DIR 环境变量 > cj-pkgs/packages/ 当前项目内
    """
    # 1. 环境变量指定
    env_dir = os.environ.get("CANGJIE_PACKAGES_DIR")
    if env_dir and os.path.isdir(env_dir):
        return env_dir

    # 2. 项目内 cj-pkgs/packages/
    from .config import PROJECT_ROOT
    local = os.path.join(PROJECT_ROOT, "..", "cj-pkgs", "packages")
    if os.path.isdir(local):
        return local
    return None


def _verify_sha256(tarball_path, sha256_path=None):
    """校验包 SHA256"""
    if not sha256_path:
        sha256_path = tarball_path + ".sha256"
    if not os.path.exists(sha256_path):
        return True  # 无校验文件则跳过
    
    import hashlib
    expected = None
    with open(sha256_path) as f:
        expected = f.read().strip().split()[0]
    
    actual = hashlib.sha256()
    with open(tarball_path, 'rb') as f:
        while chunk := f.read(8192):
            actual.update(chunk)
    
    if expected and expected.lower() == actual.hexdigest().lower():
        return True
    print_status(f"SHA256 校验失败!", "ERROR")
    print(f"  期望: {expected}")
    print(f"  实际: {actual.hexdigest()}")
    return False


def _install_from_tarball(tarball_path, install_prefix) -> None:
    """解压并安装"""
    print_status(f"解压到: {install_prefix}", "STEP")
    os.makedirs(install_prefix, exist_ok=True)
    
    with tarfile.open(tarball_path, 'r:gz') as tar:
        members = tar.getmembers()
        _safe_extractall(tar, install_prefix)
    
    # 列出安装内容
    new_items = set()
    for m in members:
        parts = m.name.split('/')
        if len(parts) >= 1:
            new_items.add(parts[0])
    
    print_status(f"安装完成 ({len(members)} 文件)", "OK")
    
    # 路径提示
    for item in sorted(new_items):
        full = os.path.join(install_prefix, item)
        if item in ('bin', 'lib', 'include'):
            print(f"     {item}/ → 建议添加到 PATH: export PATH={full}:$PATH")
        elif os.path.isfile(full):
            print(f"     📄 {item}")


def cmd_install(args: list) -> None:
    """安装预编译包 (v2 自托管注册中心)
    
    用法:
      cjc-run.py install <package_name> [version]
      cjc-run.py install <package_name> [version] --source=atomgit
      cjc-run.py install <package_name> [version] --prefix=/path/to/install
      cjc-run.py install --list                                列出可用包
    """
    if not args:
        print("用法:")
        print("  cjc-run.py install <package> [version]")
        print("  cjc-run.py install --list")
        print()
        print("示例:")
        print("  cjc-run.py install hello-cangjie")
        print("  cjc-run.py install hello-cangjie 1.0.0")
        print("  cjc-run.py install hello-cangjie --source=atomgit")
        print("  cjc-run.py install --list")
        sys.exit(1)
    
    # --list 命令
    if args[0] == "--list":
        _cmd_list_packages()
        return
    
    pkg = args[0]
    version = "latest"
    source = "local"
    prefix = os.environ.get("CANGJIE_HOME", os.path.expanduser("~/.cangjie/local"))
    
    for a in args[1:]:
        if a == "--list":
            _cmd_list_packages()
            return
        elif a.startswith("--source="):
            source = a.split("=", 1)[1]
        elif a.startswith("--prefix="):
            prefix = a.split("=", 1)[1]
        elif not a.startswith("--"):
            version = a
    
    platform = _detect_platform()
    arch = _detect_arch()
    tarball_name = f"{pkg.replace('/', '_')}-{version}-{platform}-{arch}.tar.gz"
    
    print(format_step(f"安装预编译包: {pkg} v{version}"))
    print_status(f"平台: {platform}-{arch}", "INFO")
    print_status(f"安装到: {prefix}", "INFO")
    
    # === 策略1: 本地 cj-pkgs 目录 ===
    if source == "local":
        local_dir = _find_local_pkgs()
        if local_dir:
            # 搜索可能的子目录
            for subdir in ["packages", "aarch64HarmonyOS", "."]:
                search = os.path.join(local_dir, subdir)
                tarball = os.path.join(search, tarball_name)
                if os.path.exists(tarball):
                    print_status(f"找到本地包: {tarball}", "OK")
                    if _verify_sha256(tarball):
                        _install_from_tarball(tarball, prefix)
                        return
                    else:
                        sys.exit(1)
            
            print_status("本地 cj-pkgs 中未找到此包", "WARN")
    
    # === 策略2: AtomGit Releases 下载 ===
    if source in ("atomgit", "local"):
        print_status(f"尝试从 AtomGit Releases 下载...", "STEP")
        release_url = f"{_CJ_PKGS_REPO}/releases/download/pkgs/{tarball_name}"
        
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
            tmp_path = tmp.name
        
        try:
            r = http_get(release_url, timeout=30)
            if r["success"]:
                with open(tmp_path, 'wb') as f:
                    f.write(r["data"])
                print_status(f"下载完成 ({os.path.getsize(tmp_path):,} bytes)", "OK")
                
                if _verify_sha256(tmp_path):
                    _install_from_tarball(tmp_path, prefix)
            else:
                # 区分 404 (包不存在) 与网络错误
                if r["status"] == 404:
                    print_status(f"下载失败 (HTTP 404): 包不存在或未发布", "ERROR")
                    print(f"  请确认包名和版本正确: {pkg} v{version}")
                    print(f"  查看可用包: cjc-run.py install --list")
                else:
                    print_status(f"下载失败: {r['error']}", "ERROR")
                sys.exit(1)
        finally:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        return
    
    print_status(f"未找到包: {pkg} v{version} ({platform}-{arch})", "ERROR")
    print()
    print("  尝试:")
    print("    1. 先运行 build_in_cangjie 构建此项目:")
    print(f"       cjc-run.py build {pkg} {version}")
    print("    2. 将打包产物复制到 cj-pkgs:")
    print(f"       cp archives/*/{pkg}/{version}/packaging/*.tar.gz cj-pkgs/packages/")
    print("    3. 或使用 --source=atomgit 从远程下载")
    sys.exit(1)


def _cmd_list_packages():
    """列出可用的预编译包"""
    print(format_step("可用预编译包"))
    
    # 检查本地 cj-pkgs
    local_dir = _find_local_pkgs()
    if not local_dir:
        print_status("未找到本地 cj-pkgs 目录", "WARN")
        print(f"  远程仓库: {_CJ_PKGS_REPO}")
        return
    
    # 扫描本地包
    found = []
    for subdir in ["packages", "aarch64HarmonyOS"]:
        search = os.path.join(local_dir, subdir)
        if os.path.isdir(search):
            for f in os.listdir(search):
                if f.endswith('.tar.gz') and not f.endswith('.sha256'):
                    found.append((f, subdir, os.path.getsize(os.path.join(search, f))))
    
    if not found:
        print_status("本地无预编译包", "INFO")
        print(f"  远程仓库: {_CJ_PKGS_REPO}")
        print(f"  通过 build_in_cangjie 构建后可发布到此目录")
        return
    
    print(f"\n  {'包名':<50} {'平台':<15} {'大小'}")
    print(f"  {'─'*50} {'─'*15} {'─'*10}")
    for fname, subdir, size in sorted(found):
        # 解析: name-version-platform-arch.tar.gz
        parts = fname.replace('.tar.gz', '').rsplit('-', 2)
        if len(parts) >= 3:
            name_ver = '-'.join(parts[:-2])
            plat = parts[-2]
            arch = parts[-1]
            label = f"{name_ver}"
            plat_label = f"{plat}-{arch}"
        else:
            label = fname
            plat_label = subdir
        
        # 格式化大小
        if size < 1024:
            size_str = f"{size}B"
        elif size < 1024*1024:
            size_str = f"{size/1024:.0f}KB"
        else:
            size_str = f"{size/(1024*1024):.1f}MB"
        
        has_sha = os.path.exists(os.path.join(local_dir, subdir, fname + ".sha256"))
        sha_icon = "🔒" if has_sha else "⚠ "
        print(f"  {sha_icon} {label:<48} {plat_label:<15} {size_str}")
    
    print(f"\n  共 {len(found)} 个包")
    print(f"  仓库: {_CJ_PKGS_REPO}")
