"""cjc/kg_cluster.py — A4 跨项目知识迁移 (拆分阶段2: 叶模块 re-export 壳)

机械拆分后本文件仅保留 re-export, 下游 `from ..kg_cluster import preload_for_project`
(scripts/cjc/steps/step2_deps.py) 与 `from cjc.kg_cluster import compute_clusters`
(tests/test_kg_cluster.py) 均经壳透传不变。
真实定义迁移到:
  - kg_cluster_core.py: _get_vector_index/_load_index_entries/compute_clusters/
                        get_similar_entries/get_cluster_info/_find_centroid/
                        query_relevant_entries/preload_for_project/
                        _build_project_query/_build_entries_map
                        (+ _SIMILARITY_THRESHOLD/_TOP_K_DEFAULT 常量)
  - kg_cluster_cli.py: cmd_kg_cluster/_show_cluster_summary/_cmd_info/_cmd_similar/
                       _cmd_query/_cmd_preload/_cmd_list_clusters/_cmd_rebuild
"""
from .kg_cluster_core import (
    compute_clusters, get_similar_entries, get_cluster_info,
    query_relevant_entries, preload_for_project,
    _get_vector_index, _load_index_entries, _find_centroid,
    _build_project_query, _build_entries_map,
    _SIMILARITY_THRESHOLD, _TOP_K_DEFAULT,
)
from .kg_cluster_cli import (
    cmd_kg_cluster, _show_cluster_summary, _cmd_info, _cmd_similar,
    _cmd_query, _cmd_preload, _cmd_list_clusters, _cmd_rebuild,
)
