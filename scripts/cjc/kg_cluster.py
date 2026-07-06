"""
cjc/kg_cluster.py — A4 跨项目知识迁移
======================================
基于 A1 向量化索引的条目聚类 + 新项目预加载。

功能:
  1. 条目聚类: 按错误特征向量的余弦相似度将知识条目分组
  2. 相似条目推荐: 给定一个条目返回最相似的 N 个
  3. 跨项目预加载: 新项目构建前预加载最相关的 top-K 条目

依赖:
  - vector_recall.VectorIndex (A1 char n-gram TF-IDF 向量化)
  - numpy (已有依赖)
"""

import os
import sys
import yaml

import numpy as np

from .config import GRAPH_DIR, ARCHIVES_DIR
from .utils import print_status, format_step, timestamp, log_json
from .io_helpers import load_yaml


# ================================================================
#  相似度阈值
# ================================================================

_SIMILARITY_THRESHOLD = 0.45  # 聚类相似度阈值
_TOP_K_DEFAULT = 15            # 默认返回 top-K


# ================================================================
#  向量矩阵加载 (复用 vector_recall.VectorIndex)
# ================================================================

def _get_vector_index(force_rebuild=False):
    """获取 / 初始化向量索引, 返回 (VectorIndex, success_bool)

    与 vector_recall.get_vector_index 单例的关系 (P6 审查问题3 澄清):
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


# ================================================================
#  1. 条目聚类 — 按相似度阈值分组
# ================================================================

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


# ================================================================
#  2. 相似条目推荐
# ================================================================

def get_similar_entries(entry_id, top_k=10):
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


def get_cluster_info(entry_id, threshold=_SIMILARITY_THRESHOLD):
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


# ================================================================
#  3. 跨项目预加载 — 为新项目查找最相关条目
# ================================================================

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


def preload_for_project(project_id, version=None, top_k=_TOP_K_DEFAULT):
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


def _build_project_query(project_id, version=None):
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


# ================================================================
#  CLI 入口
# ================================================================

def cmd_kg_cluster(args):
    """CLI: cjc-run.py kg-cluster [info|similar|preload|query|rebuild]
    
    用法:
      cjc-run.py kg-cluster info <entry_id>     查看条目所在聚类
      cjc-run.py kg-cluster similar <entry_id>   查看最相似的条目
      cjc-run.py kg-cluster query "<text>"       用文本查询最相关条目
      cjc-run.py kg-cluster preload <project>    模拟预加载 (查看哪些条目会被加载)
      cjc-run.py kg-cluster list                 列出所有聚类 (按大小)
      cjc-run.py kg-cluster rebuild              强制重建向量缓存后聚类
    """
    if not args:
        _show_cluster_summary()
        return

    subcmd = args[0]

    if subcmd == "info":
        if len(args) < 2:
            print("用法: cjc-run.py kg-cluster info <entry_id>")
            return
        _cmd_info(args[1])

    elif subcmd == "similar":
        if len(args) < 2:
            print("用法: cjc-run.py kg-cluster similar <entry_id>")
            return
        _cmd_similar(args[1])

    elif subcmd == "query":
        if len(args) < 2:
            print("用法: cjc-run.py kg-cluster query \"<text>\"")
            return
        _cmd_query(" ".join(args[1:]))

    elif subcmd == "preload":
        if len(args) < 2:
            print("用法: cjc-run.py kg-cluster preload <project_id> [version]")
            return
        version = args[2] if len(args) > 2 else None
        _cmd_preload(args[1], version)

    elif subcmd == "list":
        _cmd_list_clusters()

    elif subcmd == "rebuild":
        _cmd_rebuild()

    else:
        print(f"未知子命令: {subcmd}")
        print("  可用: info, similar, query, preload, list, rebuild")


def _show_cluster_summary():
    """显示聚类概览"""
    clusters_data = compute_clusters()
    total = clusters_data["total_entries"]
    cluster_count = clusters_data["cluster_count"]
    singletons = clusters_data["singletons"]

    print(format_step("🔗 条目聚类概览"))
    print(f"  总条目: {total}")
    print(f"  聚类数: {cluster_count} (阈值: {clusters_data['threshold']})")
    print(f"  孤点:   {len(singletons)} 个条目无相似条目")
    print()

    if clusters_data["clusters"]:
        print(f"  聚类大小分布:")
        size_counts = {}
        for c in clusters_data["clusters"]:
            s = len(c)
            size_counts[s] = size_counts.get(s, 0) + 1
        for size, count in sorted(size_counts.items(), reverse=True):
            bar = "█" * min(count, 20)
            print(f"    {size:3d} 条目: {bar} {count} 个聚类")

        print()
        print(f"  最大聚类 TOP 5:")
        for c in clusters_data["clusters"][:5]:
            members = ", ".join(c[:8])
            if len(c) > 8:
                members += f" ... (+{len(c)-8})"
            centroid = _find_centroid(c)
            print(f"    [{len(c):2d}] {centroid} → {members}")


def _cmd_info(entry_id):
    """显示条目所属聚类"""
    info = get_cluster_info(entry_id)
    if info is None:
        print_status(f"条目 {entry_id} 未找到或索引未就绪", "WARN")
        return

    print(format_step(f"条目 {entry_id} 聚类信息"))
    print(f"  聚类 #{info['cluster_id']} | 大小: {info['cluster_size']}")
    print(f"  质心: {info['centroid']}")
    print(f"  成员:")
    for eid in info['cluster_members']:
        tag = " ← 质心" if eid == info['centroid'] else ""
        tag += " ← 当前" if eid == entry_id else ""
        scores = get_similar_entries(eid, top_k=3)
        similar = ", ".join(f"{s['id']}({s['score']})" for s in scores[:3])
        print(f"    {eid}{tag}")
        if similar:
            print(f"       相似: {similar}")


def _cmd_similar(entry_id):
    """显示与指定条目最相似的条目"""
    results = get_similar_entries(entry_id, top_k=12)
    if not results:
        print_status(f"条目 {entry_id} 未找到或无相似条目", "WARN")
        return

    print(format_step(f"与 {entry_id} 最相似的条目"))
    entries_map = _build_entries_map()
    for r in results:
        info = entries_map.get(r["id"], {})
        title = info.get("title", "")[:50]
        cat = info.get("category", "?")
        bar_len = max(1, int(r["score"] * 20))
        bar = "█" * bar_len + "░" * (20 - bar_len)
        print(f"  {r['id']:<6} {bar} {r['score']:.3f}  [{cat}] {title}")


def _cmd_query(query_text):
    """用文本查询最相关的条目"""
    results = query_relevant_entries(query_text, top_k=_TOP_K_DEFAULT)
    if not results:
        print_status(f"无匹配结果: \"{query_text[:60]}\"", "WARN")
        return

    print(format_step(f"查询: \"{query_text[:60]}\""))
    print(f"  命中: {len(results)} 条\n")
    for r in results:
        bar = "█" * max(1, int(r["score"] * 20)) + "░" * (20 - max(1, int(r["score"] * 20)))
        print(f"  {r['id']:<6} {bar} {r['score']:.3f}  [{r['category']}] {r['title'][:60]}")


def _cmd_preload(project_id, version=None):
    """模拟预加载 — 显示哪些条目会被加载"""
    print(format_step(f"跨项目预加载模拟: {project_id}"))
    results = preload_for_project(project_id, version=version, top_k=_TOP_K_DEFAULT)

    if not results:
        print_status("无法预加载 (可能项目未注册)", "WARN")
        return

    print_status(f"将预加载 {len(results)} 条:", "OK")
    for r in results[:5]:
        print(f"    {r['id']} ({r['score']:.3f}) [{r['category']}] {r['title'][:60]}")
    if len(results) > 5:
        print(f"    ... 共 {len(results)} 条")


def _cmd_list_clusters():
    """列出所有聚类"""
    clusters_data = compute_clusters()
    if not clusters_data["clusters"]:
        print_status("无聚类数据", "WARN")
        return

    print(format_step("所有聚类"))
    for i, cluster in enumerate(clusters_data["clusters"]):
        centroid = _find_centroid(cluster)
        members = ", ".join(cluster[:8])
        if len(cluster) > 8:
            members += f" ... (+{len(cluster)-8})"
        print(f"\n  聚类 #{i} ({len(cluster)} 条, 质心: {centroid})")
        print(f"    {members}")


def _cmd_rebuild():
    """强制重建向量缓存后重新聚类"""
    idx, ok = _get_vector_index(force_rebuild=True)
    if ok:
        print_status("向量缓存已重建", "OK")
    _show_cluster_summary()
