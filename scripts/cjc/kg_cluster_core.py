"""cjc/kg_cluster_core.py — A4 跨项目知识迁移: 聚类计算 + 查询 (拆分阶段2: 自 kg_cluster.py 拆出)

机械拆分自 kg_cluster.py L39-415 (含常量 _SIMILARITY_THRESHOLD/_TOP_K_DEFAULT)。
下游 `from .kg_cluster import compute_clusters` 经壳 re-export 透传。
外部依赖 scripts/cjc/steps/step2_deps.py `from ..kg_cluster import preload_for_project` 亦经壳透传。
"""
import os
import yaml

import numpy as np

from .utils import print_status, log_json
from .io_helpers import load_yaml


# ─── 相似度阈值 (拆分阶段2 下沉: 仅 core 用, cli 经 from .kg_cluster_core import _TOP_K_DEFAULT) ───

_SIMILARITY_THRESHOLD = 0.45  # 聚类相似度阈值
_TOP_K_DEFAULT = 15            # 默认返回 top-K


# ─── 向量矩阵加载 (复用 vector_recall.VectorIndex) ───

def _get_vector_index(force_rebuild=False):
    """获取 / 初始化向量索引, 返回 (VectorIndex, success_bool)

    与 vector_recall.get_vector_index 单例的关系 (P6 审查问题3澄清):
      vector_recall.get_vector_index 是单例入口 (懒加载 _index_singleton);
      本函数是其 Adapter, 多了 (success_bool) 返回值 + force_rebuild 转发到
      VectorIndex.initialize(force_rebuild=)。force_rebuild=True 会触发矩阵
      重算 (kg_cluster cmd_rebuild 路径用), 非虚设参数。
    """
    try:
        from .vector_recall import get_vector_index
        idx = get_vector_index()
        idx.initialize(force_rebuild=force_rebuild)
        if idx.matrix is None or not idx.entry_ids:
            return None, False
        return idx, True
    except Exception as e:
        log_json("kg_cluster_warn", {"action": "load_vector_index", "error": str(e)})
        return None, False


def _load_index_entries():
    """加载 index.tsv 条目 (含 category, title, severity 等字段)"""
    try:
        from .kg_index import load_index as _load_index
        return _load_index()
    except (ImportError, OSError) as e:
        log_json("kg_cluster_warn", {"action": "load_index_entries", "error": str(e)})
        return []


# ─── 1. 条目聚类 — 按相似度阈值分组 ───

def compute_clusters(threshold=_SIMILARITY_THRESHOLD):
    """按余弦相似度阈值将条目分组

    策略:
      对每对条目计算余弦相似度, 相似度 ≥ threshold 的同属一组。
      采用并查集 (Union-Find) 避免 O(n²) 递归。

    参数:
        threshold: 相似度阈值 (默认 0.45, 值越大分组越细)

    返回:
        dict: {
            "clusters": [["C001", "C005", ...], ["C010", ...]],
            "entry_to_cluster": {"C001": 0, "C005": 0, ...},
            "singletons": ["C099", ...],  # 孤点 (无相似条目)
            "total_entries": 273,
            "cluster_count": 42,
            "threshold": 0.45,
        }
    """
    idx, ok = _get_vector_index()
    if not ok:
        return {
            "clusters": [], "entry_to_cluster": {},
            "singletons": [], "total_entries": 0,
            "cluster_count": 0, "threshold": threshold,
        }

    matrix = idx.matrix          # (n, vocab_size), L2 normalized
    entry_ids = idx.entry_ids    # ["C001", ...]
    n = len(entry_ids)

    # 并查集
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(x, y):
        rx, ry = find(x), find(y)
        if rx != ry:
            parent[ry] = rx

    # 批量计算余弦相似度 (利用 L2 归一化, 点积即余弦)
    sim_matrix = matrix @ matrix.T  # (n, n)
    np.fill_diagonal(sim_matrix, 0)  # 忽略自相似

    # 超过阈值的合并
    rows, cols = np.where(sim_matrix >= threshold)
    for i, j in zip(rows, cols):
        if i < j:  # 无向图, 只处理一次
            union(i, j)

    # 收集分组
    groups = {}
    for i in range(n):
        root = find(i)
        groups.setdefault(root, []).append(entry_ids[i])

    clusters = sorted(groups.values(), key=len, reverse=True)
    entry_to_cluster = {}
    for cluster_idx, members in enumerate(clusters):
        for eid in members:
            entry_to_cluster[eid] = cluster_idx

    singletons = [eid for eid, members in entry_to_cluster.items()
                  if len(clusters[members]) == 1]

    return {
        "clusters": clusters,
        "entry_to_cluster": entry_to_cluster,
        "singletons": singletons,
        "total_entries": n,
        "cluster_count": len(clusters),
        "threshold": threshold,
    }


# ─── 2. 相似条目推荐 ───

def get_similar_entries(entry_id: str, top_k=10) -> None:
    """返回与指定条目最相似的条目列表 (基于 TF-IDF 余弦相似度)

    参数:
        entry_id: 条目 ID (如 "C001")
        top_k: 返回 K 个最相似

    返回:
        list[dict]: [{"id": "C005", "score": 0.72}, ...]
    """
    idx, ok = _get_vector_index()
    if not ok:
        return []

    if entry_id not in idx.entry_ids:
        return []

    i = idx.entry_ids.index(entry_id)
    query_vec = idx.matrix[i:i+1]  # (1, vocab_size), L2 normalized

    scores = (idx.matrix @ query_vec.T).ravel()

    # 排序 (跳过自身)
    sorted_indices = np.argsort(scores)[::-1]
    results = []
    for j in sorted_indices:
        if idx.entry_ids[j] == entry_id:
            continue
        score = float(scores[j])
        if score > 0.05:  # 过滤低噪声
            results.append({"id": idx.entry_ids[j], "score": round(score, 4)})
        if len(results) >= top_k:
            break

    return results


def get_cluster_info(entry_id: str, threshold=_SIMILARITY_THRESHOLD) -> None:
    """获取条目所属的聚类信息

    返回:
        dict: {
            "entry_id": "C001",
            "cluster_id": 3,
            "cluster_size": 5,
            "cluster_members": ["C001", "C005", ...],
            "centroid": "C001",       # 该聚类中连接最多的条目 (近似质心)
        }
        或 None (条目未找到 / 索引未就绪)
    """
    clusters_data = compute_clusters(threshold=threshold)
    if not clusters_data["entry_to_cluster"]:
        return None

    cid = clusters_data["entry_to_cluster"].get(entry_id)
    if cid is None:
        return None

    members = clusters_data["clusters"][cid]
    # 质心: 在聚类内与其他成员平均相似度最高的条目
    centroid = _find_centroid(members)

    return {
        "entry_id": entry_id,
        "cluster_id": cid,
        "cluster_size": len(members),
        "cluster_members": members,
        "centroid": centroid,
    }


def _find_centroid(member_ids):
    """在聚类的成员中找质心 (与其他成员平均相似度最高的条目)"""
    idx, ok = _get_vector_index()
    if not ok or not member_ids:
        return member_ids[0] if member_ids else None

    rows = []
    valid_ids = []
    for eid in member_ids:
        if eid in idx.entry_ids:
            rows.append(idx.entry_ids.index(eid))
            valid_ids.append(eid)
    if not valid_ids:
        return member_ids[0]

    sub_matrix = idx.matrix[rows]             # (m, vocab_size)
    avg_sim = sub_matrix @ sub_matrix.T        # (m, m)
    np.fill_diagonal(avg_sim, 0)
    avg_scores = avg_sim.sum(axis=1)           # (m,) 其他成员的平均相似度
    best = int(np.argmax(avg_scores))
    return valid_ids[best]


# ─── 3. 跨项目预加载 — 为新项目查找最相关条目 ───

def query_relevant_entries(query_text, top_k=_TOP_K_DEFAULT):
    """根据查询文本, 返回最相关的知识条目

    用于预加载场景: 用项目名、描述、已知标签作为查询,
    找到最可能匹配的知识条目。

    参数:
        query_text: 查询文本 (项目名 / 描述 / 已知错误关键词)
        top_k: 返回 K 条最相关

    返回:
        list[dict]: [{"id": "C001", "score": 0.85, "title": "...", "category": "compile"}, ...]
    """
    if not query_text or not query_text.strip():
        return []

    # 使用 vector_recall 召回
    idx, ok = _get_vector_index()
    if not ok:
        return []

    results = idx.recall(query_text, top_k=top_k)
    if not results:
        return []

    # 补充元信息 (title, category)
    entries_map = _build_entries_map()
    enriched = []
    for r in results:
        info = entries_map.get(r["id"], {})
        enriched.append({
            "id": r["id"],
            "score": r["score"],
            "title": info.get("title", ""),
            "category": info.get("category", ""),
            "severity": info.get("severity", ""),
        })

    return enriched


def preload_for_project(project_id: str, version=None, top_k=_TOP_K_DEFAULT) -> None:
    """为新项目预加载最相关的知识条目

    在构建管线 Step1/Step2 中调用。
    通过项目名、标签、描述等构建查询文本, 返回最相关的 top-K 条目。
    结果将被预加载到引擎上下文中以提高首次构建的匹配率。

    返回:
        list[dict]: 预加载的条目列表, 空列表表示无法预加载
    """
    # 1. 构建项目查询文本
    query = _build_project_query(project_id, version)

    if not query:
        return []

    # 2. 向量召回
    results = query_relevant_entries(query, top_k=top_k)

    if results:
        # 打印预加载摘要
        categories = {}
        for r in results:
            cat = r.get("category", "unknown")
            categories[cat] = categories.get(cat, 0) + 1
        cat_str = ", ".join(f"{c}: {n}" for c, n in sorted(categories.items()))

        print_status(f"跨项目知识预加载: 已加载 {len(results)} 条相关条目", "INFO")
        print_status(f"  来源项目: {project_id}", "INFO")
        print_status(f"  查询: {query[:80]}", "INFO")
        print_status(f"  分布: {cat_str}", "INFO")

        log_json("kg_cluster_preload", {
            "project_id": project_id,
            "version": version or "",
            "query": query[:200],
            "preloaded_count": len(results),
            "top_ids": [r["id"] for r in results[:5]],
        })

    return results


def _build_project_query(project_id: str, version=None) -> None:
    """构建项目查询文本

    从项目 manifest 和版本信息中提取关键词:
      - 项目名 (去掉 namespace)
      - 项目 id (含 namespace)
      - 描述 / 标签 (如有)
      - 已知错误关键词 (从历史构建中提取)
    """
    parts = [project_id]

    # 项目级 manifest
    from .registry import _resolve_project_path
    proj_path = _resolve_project_path(project_id)
    proj_manifest = os.path.join(proj_path, "manifest.yaml")
    if os.path.exists(proj_manifest):
        try:
            m = load_yaml(proj_manifest)
            name = m.get("name", "")
            desc = m.get("description", "")
            tags = m.get("tags", [])
            repo = m.get("repo_url", "")
            if name and name != project_id:
                parts.append(name)
            if desc:
                parts.append(desc)
            if tags:
                parts.extend(tags if isinstance(tags, list) else [tags])
            if repo:
                # 从 repo URL 提取项目名
                repo_name = repo.rstrip("/").split("/")[-1]
                if repo_name:
                    parts.append(repo_name)
        except (OSError, yaml.YAMLError) as e:
            log_json("kg_cluster_warn", {"action": "parse_project_manifest", "project": project_id, "error": str(e)})

    # 版本级 manifest (已知错误信息)
    if version:
        ver_path = os.path.join(proj_path, version)
        ver_manifest = os.path.join(ver_path, "manifest.yaml")
        if os.path.exists(ver_manifest):
            try:
                m = load_yaml(ver_manifest)
                notes = m.get("notes", "")
                if notes:
                    parts.append(notes)
            except (OSError, yaml.YAMLError) as e:
                log_json("kg_cluster_warn", {"action": "parse_version_manifest", "project": project_id, "version": version, "error": str(e)})

    # 项目名中的特殊关键词 (如 markdown → md, string → str)
    name = project_id.split("/")[-1]
    special_map = {
        "markdown": "markdown md",
        "mustache": "mustache template",
        "pinyin": "pinyin chinese",
        "hello": "hello world example",
    }
    for key, val in special_map.items():
        if key in name.lower():
            parts.append(val)

    return " ".join(parts)


def _build_entries_map():
    """构建 {entry_id: {title, category, severity}} 元信息映射"""
    entries = _load_index_entries()
    return {
        e.get("id", ""): {
            "title": e.get("title", e.get("match_keywords", "")),
            "category": e.get("category", ""),
            "severity": e.get("severity", ""),
        }
        for e in entries if e.get("id")
    }
