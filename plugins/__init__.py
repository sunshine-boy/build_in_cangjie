"""
plugins/ — 插件市场

内置插件:
  - validate_manifest  — 构建前验证 manifest.yaml 完整性
  - size_report        — 构建后报告项目文件大小统计
  - auto_changelog     — 收尾时自动生成 CHANGELOG 条目

自定义插件:
  复制任意 .py 文件到本目录, 使用 @step 装饰器注册,
  build_in_cangjie 启动时自动发现并加载。
"""
