"""cjc/kg_cluster_cli.py — A4 跨项目知识迁移: CLI 入口 (拆分阶段2: 自 kg_cluster.py 拆出)

机械拆分自 kg_cluster.py L422-599 (cmd_kg_cluster/_show_cluster_summary/_cmd_info/
_cmd_similar/_cmd_query/_cmd_preload/_cmd_list_clusters/_cmd_rebuild)。
下游 `from .kg_cluster import cmd_kg_cluster` 经壳 re-export 透传。
依赖 kg_cluster_core 的全部公开/内部函数 + _TOP_K_DEFAULT 常量。
"""
from .utils import print_status, format_step
from .kg_cluster_core import (
    compute_clusters, get_similar_entries, get_cluster_info,
    query_relevant_entries, preload_for_project,
    _find_centroid, _build_entries_map, _get_vector_index,
    _TOP_K_DEFAULT,
)


def cmd_kg_cluster(args: list) -> None:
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

    elif subcmd == "auto":
        """P3-20: 自动触发跨项目知识迁移 (检查知识图谱更新并自动预加载)"""
        from .kg_cluster_core import preload_for_project
        from .config import ARCHIVES_DIR
        projects = []
        if os.path.isdir(ARCHIVES_DIR):
            projects = [p for p in os.listdir(ARCHIVES_DIR)
                       if os.path.isdir(os.path.join(ARCHIVES_DIR, p))
                       and not p.startswith(".")]
        if not projects:
            print_status("无项目可预加载", "INFO")
            return
        total = 0
        for p in projects[:10]:  # 最多处理 10 个
            try:
                entries = preload_for_project(p)
                if entries:
                    total += len(entries)
                    print_status(f"已预加载 {p}: {len(entries)} 条", "OK")
            except Exception as e:
                print_status(f"预加载 {p} 失败: {e}", "WARN")
        print_status(f"自动迁移完成: {total} 条跨项目知识", "OK")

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


def _cmd_info(entry_id: str) -> None:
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


def _cmd_similar(entry_id: str) -> None:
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


def _cmd_preload(project_id: str, version=None) -> None:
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
