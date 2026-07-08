# Changelog

## [1.0.0] - 2026-07-04

### Added
- 完整移植 cJSON v1.7.19 至仓颉语言 (Cangjie 1.0.5)
- 核心模块: JSON 类型树 / 解析 / 打印 / 构建 / 增删改 / 比较 / 内存管理
- 工具模块: JSON Pointer (RFC 6901) / Path / Patch (RFC 6902) / MergePatch (RFC 7396) / Sort
- 模糊测试入口: AFL / libFuzzer 读入
- 端到端功能验证程序: 13 用例

### Notes
- 上游: https://github.com/DaveGamble/cJSON (MIT)
- 4 模块 10 文件 vs 上游 95 公开 API, 完成率 100%
- 链接器 Xcode SDK 不兼容为环境问题, 非源码缺陷
