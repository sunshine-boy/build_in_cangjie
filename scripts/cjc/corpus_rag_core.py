"""cjc/corpus_rag_core.py - CangjieCorpus RAG 知识查询: 检索 (拆分阶段3: 自 corpus_rag.py 拆出)

机械拆分自 corpus_rag.py L107-158 + L282-527 (索引构建/语义搜索/engine_v2 集成接口)。
下游 `from ..corpus_rag import rag_lookup/_extract_search_terms` (engine_core) +
`from cjc.corpus_rag import STD_MODULES 等常量` (test_corpus) 经壳 re-export 透传不变。
"""
import os
import re
import json
from datetime import datetime

from .config import PROJECT_ROOT
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_text, save_text


# === 常量 ===
CORPUS_GIT_URL = "https://atomgit.com/Cangjie/CangjieCorpus.git"
CORPUS_DIR = os.path.join(PROJECT_ROOT, "references", "cangjie-corpus")
CORPUS_INDEX_FILE = "corpus_index.json"
RUNTIME_REPO_URL = "https://gitcode.com/Cangjie/cangjie_runtime"
RUNTIME_BRANCH = "release/1.0"

# 仓颉标准库模块列表 (对齐 cangjie_runtime release/1.0 stdlib/libs/std/)
STD_MODULES = [
    "argopt",      # 命令行参数字符串解析
    "ast",         # 语法解析器
    "binary",      # 基础数据类型与字节序转换
    "collection",  # 数据结构 (Array/List/HashMap/Set 等)
    "console",     # 标准输入/输出/错误交互
    "convert",     # 字符串类型转换与格式化
    "core",        # 标准库核心包
    "crypto",      # 对称加解密与摘要算法
    "database",    # 数据库访问
    "deriving",    # 宏自动生成接口实现
    "env",         # 进程信息与环境变量
    "fs",          # 文件系统操作
    "io",          # 输入/输出流
    "math",        # 数学运算
    "net",         # 网络通信 (TCP/UDP/HTTP)
    "objectpool",  # 对象缓存
    "overflow",    # 溢出处理
    "posix",       # POSIX 系统调用跨平台适配
    "process",     # 进程管理
    "random",      # 伪随机数生成
    "ref",         # 弱引用
    "reflect",     # 反射
    "regex",       # 正则表达式 (基于 PCRE2)
    "runtime",     # 运行时交互
    "sort",        # 排序算法
    "sync",        # 并发编程原语
    "time",        # 时间与日期
    "unicode",     # Unicode 字符处理
    "unittest",    # 单元测试框架
]

# std 库搜索优先级 (高频库优先)
STD_MODULE_PRIORITY = {
    "collection": 0.95, "io": 0.95, "convert": 0.95, "fs": 0.95,
    "core": 0.9, "sync": 0.9, "time": 0.9, "regex": 0.9,
    "math": 0.85, "net": 0.85, "console": 0.85, "env": 0.8,
    "crypto": 0.8, "random": 0.8, "sort": 0.75, "process": 0.75,
    "posix": 0.7, "unicode": 0.7, "binary": 0.7, "runtime": 0.7,
    "ast": 0.65, "reflect": 0.65, "unittest": 0.65, "argopt": 0.6,
    "deriving": 0.55, "database": 0.55, "objectpool": 0.5,
    "overflow": 0.5, "ref": 0.5,
}

# 搜索权重
SECTION_WEIGHTS = {
    "manual": 1.0,     # 用户手册最相关
    "tools": 0.9,      # 工具指南
    "libs": 0.85,      # 标准库文档 (对齐 runtime release/1.0)
    "ohos": 0.7,       # OHOS 开发指南
    "extra": 0.5,      # 扩展知识
}


# ─── Corpus 索引构建 ───

def _get_corpus_path(*subpaths):
    """获取 Corpus 目录下的子路径"""
    return os.path.join(CORPUS_DIR, *subpaths)


def _corpus_index_path():
    """Corpus 索引文件路径"""
    return os.path.join(CORPUS_DIR, CORPUS_INDEX_FILE)


def _build_index():
    """构建/重建 CangjieCorpus 全文索引"""
    if not os.path.exists(CORPUS_DIR):
        return {"status": "not_synced", "total_files": 0, "sections": {}}

    index = {
        "built_at": timestamp(),
        "total_files": 0,
        "total_chars": 0,
        "sections": {},
        "files": [],
    }

    for section in ["extra", "libs", "manual", "ohos", "tools"]:
        section_path = _get_corpus_path(section)
        if not os.path.isdir(section_path):
            continue

        files = []
        for root, dirs, filenames in os.walk(section_path):
            for fn in filenames:
                if fn.endswith(('.md', '.md')):
                    fp = os.path.join(root, fn)
                    rel_path = os.path.relpath(fp, CORPUS_DIR)
                    stat = os.stat(fp)
                    files.append({
                        "path": rel_path,
                        "size": stat.st_size,
                        "mtime": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                    })
                    index["total_chars"] += stat.st_size

        index["sections"][section] = {
            "count": len(files),
            "weight": SECTION_WEIGHTS.get(section, 0.5),
        }
        index["total_files"] += len(files)
        index["files"].extend(files)

    # 缓存索引
    save_text(_corpus_index_path(), json.dumps(index, ensure_ascii=False, indent=2))
    return index


# ─── 语义搜索 ───

def _load_content(path: str) -> None:
    """加载文档内容并提取标题和正文"""
    content = load_text(path)
    lines = content.split("\n")

    # 提取第一个标题作为标题
    title = ""
    for line in lines:
        if line.startswith("# "):
            title = line[2:].strip()
            break

    return {
        "path": path,
        "title": title or os.path.basename(path),
        "content": content,
        "lines": lines,
    }


def search_corpus(query, max_results=10, sections=None):
    """搜索 CangjieCorpus 文档

    参数:
        query: 搜索关键词
        max_results: 最大返回数
        sections: 限定搜索的分类列表 (None = 全部)

    返回:
        list[dict]: 按匹配度排序的搜索结果
    """
    if not os.path.exists(CORPUS_DIR):
        return []

    # 未索引时自动索引
    index_path = _corpus_index_path()
    if not os.path.exists(index_path):
        _build_index()

    query_lower = query.lower()
    query_tokens = set(re.findall(r'[a-z_]\w+', query_lower))

    results = []

    # 遍历文件搜索
    for root, dirs, filenames in os.walk(CORPUS_DIR):
        # 跳过 .git
        if ".git" in root:
            continue

        for fn in filenames:
            if not fn.endswith(('.md', '.md')):
                continue

            fp = os.path.join(root, fn)
            rel_path = os.path.relpath(fp, CORPUS_DIR)

            # 分类过滤
            section = rel_path.split(os.sep)[0] if os.sep in rel_path else ""
            if sections and section not in sections:
                continue

            try:
                doc = _load_content(fp)
            except (UnicodeDecodeError, OSError) as e:
                log_json("corpus_rag_warn", {"action": "search_load", "file": rel_path, "error": str(e)})
                continue

            # 计算匹配度
            title_lower = doc["title"].lower()
            content_lower = doc["content"].lower()

            # 关键词匹配
            keyword_score = 0
            for kw in query_tokens:
                if kw in title_lower:
                    keyword_score += 5  # 标题匹配权重高
                elif kw in content_lower:
                    keyword_score += 1  # 正文匹配

            # 精确短语匹配
            phrase_score = 0
            if query_lower in title_lower:
                phrase_score += 20
            elif query_lower in content_lower:
                phrase_score += 5

            total_score = keyword_score + phrase_score

            # 分类加权
            weight = SECTION_WEIGHTS.get(section, 0.5)
            total_score *= weight

            if total_score > 0:
                # 提取匹配片段
                snippet = _extract_snippet(content_lower, query_lower, doc["lines"])

                results.append({
                    "score": total_score,
                    "section": section,
                    "path": rel_path,
                    "title": doc["title"],
                    "snippet": snippet,
                    "abs_path": fp,
                })

    # 按分数排序
    results.sort(key=lambda x: x["score"], reverse=True)
    return results[:max_results]


def _extract_snippet(content_lower, query_lower, lines):
    """从文档中提取包含关键词的片段"""
    for i, line in enumerate(lines):
        if query_lower in line.lower():
            start = max(0, i - 2)
            end = min(len(lines), i + 3)
            snippet_lines = lines[start:end]
            snippet = "\n".join(snippet_lines)
            if len(snippet) > 500:
                snippet = snippet[:500] + "..."
            return snippet

    # 找不到精确行，返回文档开头
    return "\n".join(lines[:5]) + "\n..."


def _display_results(results: dict) -> None:
    """显示搜索结果的 CLI 界面"""
    if not results:
        print_status("未找到匹配结果", "INFO")
        print("  💡 提示: 可以先运行 cjc-run.py corpus sync 同步最新文档")
        return

    print(format_step("CangjieCorpus 搜索结果"))
    print(f"  找到 {len(results)} 个匹配结果\n")

    for i, r in enumerate(results[:10], 1):
        section_tag = {
            "manual": "📖", "tools": "🔧", "libs": "📚",
            "ohos": "📱", "extra": "🧩",
        }.get(r["section"], "📄")

        print(f"  [{i}] {section_tag} {r['title']}")
        print(f"      来源: {r['section']}/{r['path']}")
        print(f"      得分: {r['score']:.1f}")
        if r.get("snippet"):
            snippet = r["snippet"].strip()[:200]
            print(f"      片段: {snippet}")
        print()


# ─── engine_v2 集成接口 ───

def rag_lookup(error_msg: str, max_results=5) -> None:
    """供 engine_v2 调用的 RAG 查询接口

    当知识图谱匹配失败时，调用此方法从 CangjieCorpus 中检索相关文档。

    参数:
        error_msg: 错误消息全文
        max_results: 最大返回数

    返回:
        list[dict]: 排序后的 RAG 结果
    """
    if not os.path.exists(CORPUS_DIR):
        return []

    # 从错误消息中提取关键搜索词
    search_terms = _extract_search_terms(error_msg)

    if not search_terms:
        return []

    # 按相关性从高到低搜索各个分类
    all_results = []
    for section in ["manual", "tools", "libs", "ohos"]:
        for term in search_terms:
            results = search_corpus(term, max_results=3, sections=[section])
            all_results.extend(results)

    # 去重 + 排序
    seen_paths = set()
    unique = []
    for r in sorted(all_results, key=lambda x: x["score"], reverse=True):
        if r["path"] not in seen_paths:
            seen_paths.add(r["path"])
            unique.append(r)

    return unique[:max_results]


def _extract_search_terms(error_msg: str) -> None:
    """从错误消息中提取搜索关键词

    提取策略:
      1. 提取错误码 (如 E001, C030)
      2. 提取仓颉关键词 (compile error, link error, etc.)
      3. 提取关键短语 (前 5 个有意义的词)
      4. 提取文件类型 (.cj)
    """
    terms = []
    error_lower = error_msg.lower()

    # 错误码匹配
    code_match = re.search(r'(?:error|E)\s*(\d{3,4})', error_msg)
    if code_match:
        terms.append(code_match.group(0))

    # 仓颉关键词
    keywords = [
        'compile error', 'link error', 'runtime error',
        'undefined', 'unresolved', 'mismatch',
        'cjc', 'cjpm', 'cjfmt', 'cjlint', 'cjcov',
        'package', 'import', 'module', 'dependency',
    ]
    for kw in keywords:
        if kw in error_lower:
            terms.append(kw)

    # 提取. cj 文件名
    cj_files = re.findall(r'[\w/]+\.cj', error_msg)
    for f in cj_files:
        base = os.path.basename(f).replace('.cj', '')
        if base not in ['main', 'pkg']:
            terms.append(base)

    # 取前 5 个有意义的 token
    tokens = re.findall(r'[a-zA-Z_]\w{2,}', error_msg)
    stopwords = {'the', 'and', 'for', 'are', 'was', 'but', 'not',
                 'you', 'all', 'can', 'had', 'her', 'was',
                 'one', 'our', 'out', 'has', 'have', 'been',
                 'some', 'than', 'that', 'this', 'very',
                 'what', 'when', 'where', 'which', 'who',
                 'will', 'with', 'would'}
    meaningful = [t for t in tokens if t.lower() not in stopwords]

    # 合并，去重，取前 3 个有意义的
    for t in meaningful[:3]:
        if t not in terms:
            terms.append(t)

    return terms[:5]
