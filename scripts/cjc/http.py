"""cjc/http.py — HTTP 工具 (O2 拆分自 utils.py)

承载 HTTP GET/PUT/HEAD 工具函数, 统一超时/重试/UA。
仅依赖 time + urllib (延迟 import), 是叶模块。

O2 优化: 从 utils.py 拆出 HTTP 职责域。
utils.py re-export 保持向后兼容。
"""

import time


# ─── HTTP 常量 ─────────────────────────────────────────────────

_HTTP_TIMEOUT = 30          # 默认超时 (秒)
_HTTP_TIMEOUT_LONG = 60     # 大文件/上传超时 (秒)
_HTTP_RETRIES = 1           # 失败重试次数 (总尝试 = 1 + retries)
_HTTP_UA = "build_in_cangjie/1.0"


# ─── HTTP 函数 ─────────────────────────────────────────────────

def http_get(url: str, timeout=_HTTP_TIMEOUT, retries=_HTTP_RETRIES, headers=None) -> None:
    """HTTP GET (P2-4: 统一超时/重试/UA)

    Args:
        url: http(s) URL
        timeout: 超时秒数
        retries: 失败重试次数 (网络抖动/5xx)
        headers: 额外请求头

    Returns:
        dict: {"success": bool, "status": int, "data": bytes, "error": str}
    """
    import urllib.request
    import urllib.error
    hdrs = {"User-Agent": _HTTP_UA}
    if headers:
        hdrs.update(headers)
    last_err = ""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=hdrs, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return {"success": True, "status": resp.status, "data": resp.read(), "error": ""}
        except urllib.error.HTTPError as e:
            # 5xx 重试, 4xx 不重试
            last_err = f"HTTP {e.code}: {e.reason}"
            if e.code < 500 or attempt == retries:
                return {"success": False, "status": e.code, "data": b"", "error": last_err}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = str(e)
            if attempt == retries:
                return {"success": False, "status": 0, "data": b"", "error": last_err}
        time.sleep(0.5 * (attempt + 1))  # 简单退避
    return {"success": False, "status": 0, "data": b"", "error": last_err}


def http_put(url: str, data: dict, timeout=_HTTP_TIMEOUT_LONG, retries=_HTTP_RETRIES, headers=None) -> None:
    """HTTP PUT (P2-4: 统一超时/重试, 用于远程缓存上传)

    Args:
        url: http(s) URL
        data: bytes 请求体
        timeout: 超时秒数 (上传默认 60s)
        retries: 失败重试次数
        headers: 额外请求头

    Returns:
        dict: {"success": bool, "status": int, "error": str}
    """
    import urllib.request
    import urllib.error
    hdrs = {"User-Agent": _HTTP_UA, "Content-Type": "application/octet-stream"}
    if headers:
        hdrs.update(headers)
    last_err = ""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=data, method="PUT", headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return {"success": resp.status == 200, "status": resp.status, "error": ""}
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code}: {e.reason}"
            if e.code < 500 or attempt == retries:
                return {"success": False, "status": e.code, "error": last_err}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = str(e)
            if attempt == retries:
                return {"success": False, "status": 0, "error": last_err}
        time.sleep(0.5 * (attempt + 1))
    return {"success": False, "status": 0, "error": last_err}


def http_post(url: str, data: dict, timeout=_HTTP_TIMEOUT, retries=_HTTP_RETRIES, headers=None) -> None:
    """HTTP POST (P4: 用于 AtomGit API PR 创建等场景)

    Args:
        url: http(s) URL
        data: dict 请求体 (自动 JSON 序列化) 或 bytes
        timeout: 超时秒数
        retries: 失败重试次数 (网络抖动/5xx)
        headers: 额外请求头

    Returns:
        dict: {"success": bool, "status": int, "data": str (响应正文), "error": str}
    """
    import urllib.request
    import urllib.error
    import json as _json
    hdrs = {"User-Agent": _HTTP_UA, "Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    payload = _json.dumps(data).encode("utf-8") if isinstance(data, dict) else data
    last_err = ""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=payload, method="POST", headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return {"success": resp.status == 200 or resp.status == 201,
                        "status": resp.status, "data": body, "error": ""}
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code}: {e.reason}"
            try:
                detail = e.read().decode("utf-8", errors="replace")[:200]
                last_err += f" — {detail}"
            except Exception:
                pass
            if e.code < 500 or attempt == retries:
                return {"success": False, "status": e.code, "data": "", "error": last_err}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = str(e)
            if attempt == retries:
                return {"success": False, "status": 0, "data": "", "error": last_err}
        time.sleep(0.5 * (attempt + 1))
    return {"success": False, "status": 0, "data": "", "error": last_err}


def http_head(url: str, timeout=_HTTP_TIMEOUT, retries=_HTTP_RETRIES) -> None:
    """HTTP HEAD (P2-4: 统一超时/重试, 用于远程缓存存在性检查)

    Returns:
        dict: {"success": bool, "status": int, "exists": bool, "error": str}
    """
    import urllib.request
    import urllib.error
    hdrs = {"User-Agent": _HTTP_UA}
    last_err = ""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, method="HEAD", headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return {"success": True, "status": resp.status,
                        "exists": resp.status == 200, "error": ""}
        except urllib.error.HTTPError as e:
            # 404 表示不存在, 非 4xx 重试
            last_err = f"HTTP {e.code}: {e.reason}"
            if e.code == 404:
                return {"success": True, "status": 404, "exists": False, "error": ""}
            if e.code < 500 or attempt == retries:
                return {"success": False, "status": e.code, "exists": False, "error": last_err}
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last_err = str(e)
            if attempt == retries:
                return {"success": False, "status": 0, "exists": False, "error": last_err}
        time.sleep(0.5 * (attempt + 1))
    return {"success": False, "status": 0, "exists": False, "error": last_err}
