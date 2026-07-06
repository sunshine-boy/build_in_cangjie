# port.py / kg_cluster.py 机械拆分蓝图（拆分阶段2）

> 上下文约束：机械拆分需大量读写（两文件1248行+4叶模块+re-export壳+测试迁移），
> 需在新会话上下文充足时执行。本蓝图扫清所有决策，下一会话可直接按图施工。

## port.py 拆分（649行 → 4叶模块 + re-export壳）

### 职责群边界（已含分区注释）
| 职责群 | 行范围 | 函数 | 拆到 |
|------|------|------|------|
| 分析 | L65-211 | analyze_repo/_infer_package/_count_classes/_print_analysis | port_analysis.py |
| 骨架生成 | L218-307 | generate_scaffold | port_skeleton.py |
| Java映射 | L310-448 | _java_pkg_to_cj_module/_generate_cj_skeleton/_java_import_to_cj/_java_type_to_cj/_java_types_to_cj/_generate_cjpm_toml/_generate_g5_mapping | port_codegen.py |
| 清单+CLI | L490-649 | list_ports/cmd_port/_find_latest_analysis/_cmd_port_list | port_cli.py |

### 跨职责调用图（re-export 壳需保）
- port_cli.cmd_port → port_analysis._find_latest_analysis
- port_cli.cmd_port → port_skeleton.generate_scaffold（经 cmd_port 调）
- port_cli._cmd_port_list → port_analysis.list_ports（L490在分析群？核实：list_ports L490-529 跨清单群，归 port_cli）
- port_skeleton.generate_scaffold → port_codegen._java_pkg_to_cj_module/_generate_cj_skeleton/_generate_cjpm_toml/_generate_g5_mapping
- port_codegen._generate_cj_skeleton → port_codegen._java_import_to_cj/_java_types_to_cj/_java_type_to_cj（同叶内部）
- port_analysis.analyze_repo → port_analysis._infer_package/_count_classes/_print_analysis（同叶内部）

### re-export 壳（port.py 保留为兼容入口）
```python
"""cjc/port.py — D2 TPC 移植自动化 (拆分阶段2: 叶模块 re-export 壳)

机械拆分后本文件仅保留 re-export, 下游 `from .port import cmd_port` 不变。
真实定义迁移到:
  - port_analysis.py: analyze_repo/_infer_package/_count_classes/_print_analysis/_find_latest_analysis
  - port_skeleton.py: generate_scaffold
  - port_codegen.py: _java_pkg_to_cj_module/_generate_cj_skeleton/_java_import_to_cj/
                     _java_type_to_cj/_java_types_to_cj/_generate_cjpm_toml/_generate_g5_mapping
  - port_cli.py: list_ports/cmd_port/_cmd_port_list
"""
from .port_analysis import analyze_repo, _infer_package, _count_classes, _print_analysis, _find_latest_analysis
from .port_skeleton import generate_scaffold
from .port_codegen import (
    _java_pkg_to_cj_module, _generate_cj_skeleton, _java_import_to_cj,
    _java_type_to_cj, _java_types_to_cj, _generate_cjpm_toml, _generate_g5_mapping,
)
from .port_cli import list_ports, cmd_port, _cmd_port_list

# 常量（被多叶模块共享, 留在壳或下沉到 port_codegen）
_PORTS_DIR = os.path.join(ARCHIVES_DIR, "_port_analysis")
_JAVA_EXT = (".java", ".kt", ".kts")
_CJ_EXT = (".cj", ".cangjie")
_PKG_MODULE_MAP = { ... }  # 真实定义留 port_codegen, 其他叶延迟 import
```

### 常量归属决策
- `_PKG_MODULE_MAP` 仅 port_codegen 用 → 下沉到 port_codegen.py
- `_JAVA_EXT`/`_CJ_EXT` 被 port_analysis + port_skeleton 用 → 留壳或各叶延迟 import（建议留壳并 re-export）
- `_PORTS_DIR` 被 port_analysis + port_cli 用 → 同上

### 测试迁移
- tests/test_port.py 现 `from cjc.port import _java_pkg_to_cj_module, _java_import_to_cj, _java_type_to_cj`
- re-export 壳保兼容, **测试不需改**（re-export 透传真实定义）

---

## kg_cluster.py 拆分（599行 → 2叶模块 + re-export壳）

### 职责群边界
| 职责群 | 行范围 | 函数 | �拆到 |
|------|------|------|------|
| 聚类计算+查询 | L39-402 | _get_vector_index/_load_index_entries/compute_clusters/get_similar_entries/get_cluster_info/_find_centroid/query_relevant_entries/preload_for_project/_build_project_query/_build_entries_map | kg_cluster_core.py |
| CLI | L422-599 | cmd_kg_cluster/_show_cluster_summary/_cmd_info/_cmd_similar/_cmd_query/_cmd_preload/_cmd_list_clusters/_cmd_rebuild | kg_cluster_cli.py |

### 外部依赖（拆分后必须保）
- `scripts/cjc/steps/step2_deps.py:29` → `from ..kg_cluster import preload_for_project`
- re-export 壳保 `preload_for_project` 透传, step2_deps 不需改

### re-export 壳
```python
"""cjc/kg_cluster.py — A4 跨项目知识迁移 (拆分阶段2: 叶模块 re-export 壳)"""
from .kg_cluster_core import (
    compute_clusters, get_similar_entries, get_cluster_info,
    query_relevant_entries, preload_for_project, _get_vector_index,
    _load_index_entries, _find_centroid, _build_project_query, _build_entries_map,
)
from .kg_cluster_cli import cmd_kg_cluster
```

### 常量归属
- `_SIMILARITY_THRESHOLD`/`_TOP_K_DEFAULT` 仅 core 用 → 下沉到 kg_cluster_core.py

### 测试迁移
- tests/test_kg_cluster.py re-export 壳保兼容, **测试不需改**

---

## 执行顺序（下一会话）

1. **port.py 拆分**（零外部依赖，最安全）
   a. 写 port_analysis.py（L65-211 + _find_latest_analysis L597-630）
   b. 写 port_codegen.py（L310-448 + _PKG_MODULE_MAP 常量）
   c. 写 port_skeleton.py（L218-307, from .port_codegen import 必要函数）
   d. 写 port_cli.py（L490-529 list_ports + L536-649 cmd_port/_cmd_port_list, from .port_analysis import _find_latest_analysis）
   e. port.py 改为 re-export 壳
   f. 实跑 pytest tests/test_port.py + arch-lint 验证 oversized:port 消失

2. **kg_cluster.py 拆分**
   a. 写 kg_cluster_core.py（L39-402 + 常量）
   b. 写 kg_cluster_cli.py（L422-599, from .kg_cluster_core import 必要函数）
   c. kg_cluster.py 改为 re-export 壳
   d. 实跑 pytest tests/test_kg_cluster.py + arch-lint 验证 oversized:kg_cluster 消失
   e. 核实 step2_deps `from ..kg_cluster import preload_for_project` 仍工作

3. **全量验证 + 提交**
   a. pytest tests/ -q 零回归
   b. arch-lint 确认 port/kg_cluster 退出 oversized 列表
   c. git commit "refactor: 拆分阶段2 — port/kg_cluster 机械拆为叶模块"

## 风险点
- port_skeleton.generate_scaffold L240 `from .registry import _resolve_project_path` 延迟 import → 拆到 port_skeleton.py 后保持延迟 import 不变
- port_codegen._generate_cj_skeleton 用 re 模块 → port_codegen.py 顶层 import re
- arch-lint reexport_map 会扫到 port.py/kg_cluster.py 壳的 re-export → 需在 test_arch_lint 断言中接受（或 arch-lint 增"壳文件"豁免）
