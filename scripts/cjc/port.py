"""cjc/port.py — D2 TPC 移植自动化 (拆分阶段2: 叶模块 re-export 壳)

机械拆分后本文件仅保留 re-export, 下游 `from .port import cmd_port` 不变。
真实定义迁移到:
  - port_analysis.py: analyze_repo/_infer_package/_count_classes/_print_analysis/
                      _find_latest_analysis/list_ports (+ _PORTS_DIR/_JAVA_EXT/_CJ_EXT 常量)
  - port_skeleton.py: generate_scaffold
  - port_codegen.py: _java_pkg_to_cj_module/_generate_cj_skeleton/_java_import_to_cj/
                     _java_type_to_cj/_java_types_to_cj/_generate_cjpm_toml/_generate_g5_mapping
                     (+ _PKG_MODULE_MAP 常量)
  - port_cli.py: cmd_port/_cmd_port_list
"""
from .port_analysis import (
    analyze_repo, _infer_package, _count_classes, _print_analysis,
    _find_latest_analysis, list_ports,
    _PORTS_DIR, _JAVA_EXT, _CJ_EXT,
)
from .port_skeleton import generate_scaffold
from .port_codegen import (
    _java_pkg_to_cj_module, _generate_cj_skeleton, _java_import_to_cj,
    _java_type_to_cj, _java_types_to_cj, _generate_cjpm_toml, _generate_g5_mapping,
    _PKG_MODULE_MAP,
)
from .port_cli import cmd_port, _cmd_port_list
