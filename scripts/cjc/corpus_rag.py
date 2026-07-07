"""cjc/corpus_rag.py - CangjieCorpus RAG 知识查询 (拆分阶段3: 叶模块 re-export 壳)

机械拆分后本文件仅保留 re-export, 下游引用不变:
  - scripts/cjc/engine_core.py `from .corpus_rag import rag_lookup, _extract_search_terms`
  - tests/test_corpus.py `from cjc.corpus_rag import STD_MODULES 等常量`
  - tests/test_engine.py / test_agent.py `from cjc.corpus_rag import rag_lookup/_extract_search_terms`
  - cjc-run.py `from cjc.corpus_rag import cmd_corpus`
真实定义迁移到:
  - corpus_rag_core.py: _get_corpus_path/_corpus_index_path/_build_index/_load_content/
                        search_corpus/_extract_snippet/_display_results/rag_lookup/
                        _extract_search_terms
                        (+ CORPUS_GIT_URL/CORPUS_DIR/CORPUS_INDEX_FILE/RUNTIME_REPO_URL/
                           RUNTIME_BRANCH/STD_MODULES/STD_MODULE_PRIORITY/SECTION_WEIGHTS 常量)
  - corpus_rag_cli.py: cmd_corpus/_cmd_corpus_sync/_cmd_corpus_status
"""
from .corpus_rag_core import (
    _get_corpus_path, _corpus_index_path, _build_index, _load_content,
    search_corpus, _extract_snippet, _display_results, rag_lookup, _extract_search_terms,
    CORPUS_GIT_URL, CORPUS_DIR, CORPUS_INDEX_FILE, RUNTIME_REPO_URL, RUNTIME_BRANCH,
    STD_MODULES, STD_MODULE_PRIORITY, SECTION_WEIGHTS,
)
from .corpus_rag_cli import cmd_corpus, _cmd_corpus_sync, _cmd_corpus_status
