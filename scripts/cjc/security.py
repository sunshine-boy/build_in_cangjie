"""cjc/security.py — 安全工具 (O2 拆分自 utils.py)

承载路径穿越防护等安全相关函数。
仅依赖 os/tarfile, 是叶模块。

O2 优化: 从 utils.py 拆出安全职责域。
utils.py re-export 保持向后兼容。
"""

import os
import hashlib
import tarfile


def _compute_sha256(filepath: str) -> None:
    """计算文件 SHA256 (N1 下沉: 统一 trace/package_builder/patch_pipeline 三副本)

    用 64KB chunk 缓冲区 (取自 patch_pipeline 版, 较 8KB 版更高效)。
    """
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            sha.update(chunk)
    return sha.hexdigest()


def _safe_extractall(tar, path: str) -> None:
    """安全解压 tar 包, 防路径穿越 (path traversal) 攻击

    P0-1 修复: 旧代码 `tar.extractall(path)` 直接解压, 恶意 tar 包可写入
    `../../etc/passwd` 等任意路径。本函数:
      - 优先使用 Python 3.12+ 的 `filter='data'` (官方推荐, 拒绝绝对路径/
        软链接/.. 等危险成员); 3.9-3.11 无该参数, 回退到逐成员校验
      - 旧版本回退到逐成员校验 (name 不含 .. / 非绝对路径 / 非软链接指向外部)

    Args:
        tar: 已打开的 tarfile.TarFile 对象
        path: 解压目标目录
    """
    # 优先用 3.12+ 的 data filter (3.9-3.11 无 filter 参数, 走 TypeError 回退)
    try:
        tar.extractall(path, filter="data")
        return
    except TypeError:
        # 旧 Python 无 filter 参数, 走手动校验
        pass

    base = os.path.realpath(path)
    for member in tar.getmembers():
        # 拒绝绝对路径
        if os.path.isabs(member.name) or member.name.startswith("/"):
            raise ValueError(f"拒绝绝对路径成员: {member.name}")
        # 拒绝 .. 穿越
        if ".." in member.name.split("/"):
            raise ValueError(f"拒绝路径穿越成员: {member.name}")
        # 校验最终落点在 base 内
        target = os.path.realpath(os.path.join(path, member.name))
        if not (target == base or target.startswith(base + os.sep)):
            raise ValueError(f"成员逃逸目标目录: {member.name}")
        # 软链接需校验 linkname 不指向外部
        if member.issym() or member.islnk():
            link_target = os.path.realpath(os.path.join(path, member.linkname))
            if not (link_target == base or link_target.startswith(base + os.sep)):
                raise ValueError(f"软链接指向外部: {member.name} -> {member.linkname}")

    tar.extractall(path)
