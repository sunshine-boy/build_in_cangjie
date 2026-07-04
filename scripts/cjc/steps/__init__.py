"""steps/ — 构建步骤处理器子包 (自 driver.py G1 拆分)

每个文件包含一个 @step 注册的构建步骤处理器。
driver.py 保留: _STEP_HANDLERS, step() 装饰器, cmd_build, _execute_step
"""

from . import step1_register
from . import step2_deps
from . import step25_prescan
from . import step3_env
from . import step4_build
from . import step5_test
from . import step6_lint
from . import step7_cov
from . import step8_package
from . import step9_verify
from . import step10_finish
