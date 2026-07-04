"""
cjc/kg_index.py — 知识图谱索引加载 (自 engine_v2.py 拆分)
===========================================================
消除 engine_v2.py 与 engine.py (历史) 之间的循环导入隐患。

P3-6: 将 _load_index 从 engine_v2 抽离到此独立模块，
所有需要加载知识图谱索引的模块统一从 kg_index 导入。

⚠️ 此模块必须是叶节点（leaf module）：
   只依赖 cjc.config（常量层），绝不能反向导入 engine_v2 或其他业务模块。
   任何在此文件中添加 `from .engine_v2 import ...` 的行为都会重新引入循环依赖。
"""

import os

from .config import GRAPH_DIR


def load_index():
    """加载知识图谱主索引 (index.tsv)

    返回:
        list[dict]: 每个条目包含 headers 对应的字段
    """
    index_path = os.path.join(GRAPH_DIR, "index.tsv")
    if not os.path.exists(index_path):
        return []

    entries = []
    with open(index_path, "r", encoding="utf-8") as f:
        lines = f.read().strip().split("\n")
        if len(lines) < 2:
            return []

        headers = lines[0].split("\t")
        for line in lines[1:]:
            if not line.strip():
                continue
            values = line.split("\t")
            entry = dict(zip(headers, values))
            entries.append(entry)

    return entries
