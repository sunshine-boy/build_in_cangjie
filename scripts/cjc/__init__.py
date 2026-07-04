"""
cjc/__init__.py - 模块初始化

注意: 不使用 `from .config import *` / `from .utils import *` 星号导入。
原因: (1) 污染包命名空间，混入 os/sys/json/yaml 等第三方模块；
      (2) 使 pyflakes 无法检测未定义名称，掩盖 #3/#4 类 NameError bug。
外部代码应通过子模块路径显式访问，如 `from cjc.config import GRAPH_DIR`、
`from cjc.utils import load_yaml`。
"""
