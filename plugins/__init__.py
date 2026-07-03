"""plugins/sample_custom_step.py — 示例: 自定义构建步骤

将此文件复制到 plugins/ 目录下，build_in_cangjie 会自动发现并注册。

用法:
  1. 复制此文件为 plugins/my_step.py
  2. 修改 @step("Step11") 的步骤名和目标功能
  3. 运行 cjc-run.py build <project> — 新步骤自动出现在管线中
"""

from cjc.utils import print_status


# 使用 @step 装饰器注册自定义步骤
# 从 cjc.driver 导入 step 装饰器
from cjc.driver import step


@step("Custom: validate")
def custom_validate(ctx):
    """自定义验证步骤: 在所有步骤之后运行"""
    project_id = ctx.get("project_id", "unknown")
    print_status(f"自定义验证: {project_id}", "STEP")
    print_status("自定义验证通过", "OK")


# 如果需要更多步骤，只需添加更多 @step 装饰的函数
# 步骤名会自动合并到 BUILD_STEPS 中

# @step("Custom: report")
# def custom_report(ctx):
#     """自定义报告步骤"""
#     print_status("生成自定义报告...", "STEP")
