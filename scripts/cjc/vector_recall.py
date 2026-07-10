"""
cjc/vector_recall.py - char n-gram TF-IDF 向量召回
====================================================

A1 知识图谱智能化升级: 向量化检索

架构: 召回 + 重排
  - 本模块负责"召回"阶段: char 3-gram + TF-IDF 向量化 + 余弦相似度
  - engine_v2._coarse_filter_v2 负责"重排"阶段: 五维评分 (关键词/Jaccard/stage/severity/context)
  - 向量召回 top-30 候选 → 五维评分精排 → 现有管线不变

为什么 char n-gram 而非 sentence-embedding:
  - 项目坚持零外部依赖 + 离线运行 (sentence-transformers 依赖 torch ~2GB)
  - char 3-gram 能捕获:
    * 拼写错误: "unresoved" vs "unresolved" 共享 "unr"/"res"/"olv" 等 trigram
    * 部分语义近似: 不同单词共享字符片段
    * 跨语言: 中英混合错误信息无需分词
  - 273 条 × ~2000 维向量矩阵 ~5MB, 纯 numpy 运算, <10ms 查询

缓存策略:
  - 首次调用时计算 273 条的 TF-IDF 矩阵, 缓存到 archives/.vector_cache/
  - 知识图谱变更后 (graph add) 自动失效 (基于 index.tsv mtime)
  - P0-2 修复: 改用 JSON + numpy .npz 替代 pickle, 消除反序列化任意代码执行风险
"""

import os
import json
import math
from collections import Counter

import numpy as np

from .config import GRAPH_DIR, ARCHIVES_DIR
from .utils import log_json


# ================================================================
#  配置
# ================================================================

NGRAM_SIZE = 3          # char trigram
TOP_K_RECALL = 30       # 召回 top-30 候选
CACHE_DIR = os.path.join(ARCHIVES_DIR, ".vector_cache")


# ================================================================
#  char n-gram 分词
# ================================================================

def _char_ngrams(text: str, n=NGRAM_SIZE) -> None:
    """将文本分解为 char n-gram 集合

    "unresolved" n=3 → {"unr", "nre", "res", "eso", "sol", "olv", "lve", "ved"}

    小写化 + 去空格, 让 "Unresolved Reference" 和 "unresolved reference"
    产生相同 n-gram。
    """
    if not text:
        return []
    text = text.lower().replace(" ", "").replace("\t", "").replace("\n", "")
    if len(text) < n:
        return [text] if text else []
    return [text[i:i+n] for i in range(len(text) - n + 1)]


def _build_document_text(entry: dict) -> None:
    """从索引条目构建用于向量化的文档文本

    拼接 title + match_keywords (去引号), 这是知识图谱最核心的匹配字段。
    不拼 root_cause/solution (太长会稀释信号)。
    """
    parts = []
    for key in ("title", "match_keywords"):
        val = entry.get(key, "").strip('"').strip()
        if val:
            parts.append(val)
    return " ".join(parts)


# ================================================================
#  TF-IDF 向量化
# ================================================================

class NGramVectorizer:
    """char n-gram TF-IDF 向量化器

    fit(): 学习词汇表 + IDF
    transform(): 文档 → TF-IDF 向量
    """

    def __init__(self, n=NGRAM_SIZE):
        self.n = n
        self.vocabulary_ = {}   # {ngram: index}
        self.idf_ = None        # numpy array, shape=(vocab_size,)

    def fit(self, documents):
        """学习词汇表 + IDF

        documents: list[str], 每个元素是一个文档文本
        """
        # 1. 构建词汇表
        doc_freq = Counter()  # {ngram: 出现该 ngram 的文档数}
        for doc in documents:
            ngrams = set(_char_ngrams(doc, self.n))
            for ng in ngrams:
                doc_freq[ng] += 1

        # 词汇表按频率排序 (高频在前, 利于 cache 局部性)
        self.vocabulary_ = {
            ng: idx for idx, (ng, _) in enumerate(doc_freq.most_common())
        }

        # 2. 计算 IDF (smoothed)
        n_docs = len(documents)
        self.idf_ = np.zeros(len(self.vocabulary_), dtype=np.float64)
        for ng, idx in self.vocabulary_.items():
            # smoothed idf: log((1 + N) / (1 + df)) + 1
            self.idf_[idx] = math.log((1 + n_docs) / (1 + doc_freq[ng])) + 1

        return self

    def transform(self, documents):
        """文档列表 → TF-IDF 矩阵

        Returns: numpy array, shape=(n_docs, vocab_size), L2 归一化
        """
        if not self.vocabulary_:
            return np.zeros((len(documents), 0), dtype=np.float64)

        matrix = np.zeros((len(documents), len(self.vocabulary_)), dtype=np.float64)

        for row, doc in enumerate(documents):
            ngrams = _char_ngrams(doc, self.n)
            if not ngrams:
                continue
            # TF: 词频
            tf = Counter(ngrams)
            for ng, count in tf.items():
                col = self.vocabulary_.get(ng)
                if col is not None:
                    matrix[row, col] = count * self.idf_[col]

        # L2 归一化 (余弦相似度需要)
        norms = np.linalg.norm(matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1.0  # 避免除零
        matrix = matrix / norms

        return matrix

    def fit_transform(self, documents):
        """fit + transform 一步完成"""
        return self.fit(documents).transform(documents)


# ================================================================
#  向量索引 (带缓存)
# ================================================================

class VectorIndex:
    """知识图谱向量索引

    构建/加载 273 条的 TF-IDF 向量矩阵, 提供召回接口。

    缓存策略:
      - 序列化 vectorizer (vocabulary+idf) 到 JSON, matrix 到 .npz, entry_ids 到 JSON
      - 基于 index.tsv mtime 判断缓存是否失效
      - P0-2: 弃用 pickle, 消除反序列化任意代码执行风险
    """

    def __init__(self):
        self.vectorizer = None
        self.matrix = None        # (n_entries, vocab_size)
        self.entry_ids = []       # ["C001", "C002", ...]
        self._initialized = False

    def _cache_meta_path(self):
        """vectorizer + entry_ids 的 JSON 缓存路径"""
        return os.path.join(CACHE_DIR, "ngram_index.json")

    def _cache_matrix_path(self):
        """TF-IDF 矩阵的 .npz 缓存路径 (numpy 原生格式, 非 pickle)"""
        return os.path.join(CACHE_DIR, "ngram_matrix.npz")

    def _is_cache_valid(self, index_tsv_path):
        """缓存是否有效 (index.tsv 未变更)"""
        meta = self._cache_meta_path()
        matrix = self._cache_matrix_path()
        if not (os.path.exists(meta) and os.path.exists(matrix)):
            return False
        if not os.path.exists(index_tsv_path):
            return False
        # meta 文件代表整体缓存的写入时间
        return os.path.getmtime(meta) >= os.path.getmtime(index_tsv_path)

    def _build_from_index(self, index_entries):
        """从 index.tsv 条目构建向量矩阵"""
        documents = []
        self.entry_ids = []
        for entry in index_entries:
            doc = _build_document_text(entry)
            if doc:
                documents.append(doc)
                self.entry_ids.append(entry.get("id", ""))

        self.vectorizer = NGramVectorizer(n=NGRAM_SIZE)
        self.matrix = self.vectorizer.fit_transform(documents)
        self._initialized = True

    def _save_cache(self):
        """保存到 JSON + npz 缓存 (P0-2: 弃用 pickle)

        - vectorizer.vocabulary_ (dict[str,int]) + idf_ (ndarray) → JSON (idf 用 list)
        - matrix (ndarray) → .npz (numpy 原生格式)
        - entry_ids (list[str]) → JSON
        所有内容均为纯数据, 反序列化时无任意代码执行风险。
        """
        os.makedirs(CACHE_DIR, exist_ok=True)
        # 元数据 JSON: vocabulary + idf + entry_ids
        meta = {
            "ngram_size": self.vectorizer.n,
            "vocabulary": self.vectorizer.vocabulary_,
            "idf": self.vectorizer.idf_.tolist() if self.vectorizer.idf_ is not None else None,
            "entry_ids": self.entry_ids,
        }
        with open(self._cache_meta_path(), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False)
        # 矩阵用 numpy .npz (非 pickle)
        np.savez(self._cache_matrix_path(), matrix=self.matrix)

    def _load_cache(self):
        """从 JSON + npz 缓存加载 (P0-2: 弃用 pickle)"""
        with open(self._cache_meta_path(), "r", encoding="utf-8") as f:
            meta = json.load(f)
        # 重建 vectorizer
        vec = NGramVectorizer(n=meta.get("ngram_size", NGRAM_SIZE))
        vec.vocabulary_ = meta["vocabulary"]
        idf_list = meta.get("idf")
        vec.idf_ = np.array(idf_list, dtype=np.float64) if idf_list is not None else None
        self.vectorizer = vec
        # 加载矩阵
        with np.load(self._cache_matrix_path()) as data:
            self.matrix = data["matrix"]
        self.entry_ids = meta["entry_ids"]
        self._initialized = True

    def initialize(self, index_entries=None, force_rebuild=False):
        """初始化向量索引 (带缓存)

        Args:
            index_entries: _load_index() 返回的条目列表; None 则从 GRAPH_DIR 加载
            force_rebuild: True 则强制重建 (忽略缓存)
        """
        if self._initialized and not force_rebuild:
            return

        index_tsv_path = os.path.join(GRAPH_DIR, "index.tsv")

        # 尝试加载缓存
        if not force_rebuild and self._is_cache_valid(index_tsv_path):
            try:
                self._load_cache()
                return
            except (OSError, ValueError, EOFError, KeyError) as e:  # 缓存损坏, 重建
                log_json("vector_recall_warn", {"action": "load_cache", "error": str(e)})

        # 从 index_entries 或文件加载
        if index_entries is None:
            index_entries = self._load_index_from_file()

        if not index_entries:
            self.matrix = None
            self._initialized = True
            return

        self._build_from_index(index_entries)
        self._save_cache()

    def _load_index_from_file(self):
        """从 index.tsv 加载条目 (与 engine_v2._load_index 同逻辑)"""
        index_tsv_path = os.path.join(GRAPH_DIR, "index.tsv")
        if not os.path.exists(index_tsv_path):
            return []
        entries = []
        with open(index_tsv_path, "r", encoding="utf-8") as f:
            lines = f.read().strip().split("\n")
            if len(lines) < 2:
                return []
            headers = lines[0].split("\t")
            for line in lines[1:]:
                if not line.strip():
                    continue
                values = line.split("\t")
                entries.append(dict(zip(headers, values)))
        return entries

    def recall(self, query_text, top_k=TOP_K_RECALL):
        """向量召回 top-K 候选

        Args:
            query_text: 错误信息 / 查询文本
            top_k: 返回前 K 个

        Returns:
            list[dict]: [{"id": "C001", "score": 0.85}, ...] 按 score 降序
            空列表表示索引未就绪或无匹配
        """
        if not self._initialized:
            self.initialize()
        if self.matrix is None or self.vectorizer is None or not self.entry_ids:
            return []

        # 查询向量化
        query_vec = self.vectorizer.transform([query_text])  # (1, vocab_size)
        if query_vec.shape[1] == 0:
            return []

        # 余弦相似度 (矩阵已 L2 归一化, 点积即余弦)
        # P1-4 NaN 守卫: char n-gram 矩阵在极端查询下可能触发数值溢出 (RuntimeWarning: overflow/invalid)
        # 一旦 scores 含 NaN, argpartition/argsort 排序行为异常, NaN 会占据 top-K 挤掉有效结果
        with np.errstate(invalid="ignore", over="ignore", divide="ignore"):
            scores = (self.matrix @ query_vec.T).ravel()  # (n_entries,)
        if not np.all(np.isfinite(scores)):
            scores = np.where(np.isfinite(scores), scores, -1.0)  # NaN/inf 降为 -1, 必落 top-K 外

        # top-K
        k = min(top_k, len(scores))
        if k <= 0:
            return []

        # argpartition 比 argsort 快 (O(n) vs O(n log n))
        top_indices = np.argpartition(scores, -k)[-k:]
        # 按分数降序
        top_indices = top_indices[np.argsort(scores[top_indices])[::-1]]

        results = []
        for idx in top_indices:
            score = float(scores[idx])
            if score > 0:  # 过滤零分
                results.append({
                    "id": self.entry_ids[idx],
                    "score": round(score, 4),
                })
        return results


# ================================================================
#  模块级单例 (懒加载)
# ================================================================

_index_singleton = None


def get_vector_index():
    """获取向量索引单例 (懒加载, 首次调用时构建)"""
    global _index_singleton
    if _index_singleton is None:
        _index_singleton = VectorIndex()
        _index_singleton.initialize()
    return _index_singleton


def vector_recall(error_msg: str, top_k=TOP_K_RECALL) -> None:
    """向量召回 top-K 候选 (供 engine_v2 调用)

    Args:
        error_msg: 编译错误信息
        top_k: 召回数量

    Returns:
        list[dict]: [{"id": "C001", "score": 0.85}, ...] 按 score 降序
    """
    if not error_msg:
        return []
    try:
        idx = get_vector_index()
        return idx.recall(error_msg, top_k=top_k)
    except Exception as e:
        # 向量召回失败不影响主流程, engine_v2 会 fallback 到关键词匹配
        # numpy 矩阵运算内部异常不可控, 保留 broad 但加日志
        log_json("vector_recall_warn", {"action": "recall", "error": str(e)})
        return []


def rebuild_vector_cache():
    """重建向量缓存 (知识图谱变更后调用)"""
    global _index_singleton
    _index_singleton = None
    idx = VectorIndex()
    idx.initialize(force_rebuild=True)
    return len(idx.entry_ids) if idx.entry_ids else 0
