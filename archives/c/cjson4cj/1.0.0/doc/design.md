# cjson4cj 设计文档

## 上游
- 仓库: https://github.com/DaveGamble/cJSON
- 版本: v1.7.19
- 许可证: MIT

## 移植目标
将 cJSON (C 语言 JSON 库) 完整移植为仓颉语言 (Cangjie 1.0.5) 三方库，
覆盖 JSON 类型树、解析器、打印器、工具模块 (Pointer/Patch)、模糊测试全功能。

## 模块映射

| 上游文件 | 行数 | 仓颉文件 | 说明 |
|----------|------|----------|------|
| `cJSON.c` + `cJSON.h` | 3512 | `types.cj` `parse.cj` `memory.cj` `operations.cj` `print.cj` `numparse.cj` | 核心: 类型树/解析/打印/构建/增删改/比较/内存 |
| `cJSON_Utils.c` + `cJSON_Utils.h` | 1569 | `pointer.cj` `patch.cj` | 工具: JSON Pointer/Path/Patch/MergePatch/Sort |
| `fuzzing/*.c` | 307 | `fuzz.cj` | 模糊测试入口 |
| `test.c` | — | `demo.cj` | 端到端验证 (13 用例) |

总计: 10 仓颉文件 vs 上游 95 公开 API, 完成率 100%

## 架构

```
.
├── doc/            设计文档与 API 说明
├── src/            仓颉源码 (平铺, 统一 package cjson4cj)
│   ├── types.cj      类型树与数据结构
│   ├── parse.cj      解析器
│   ├── memory.cj     内存管理 & 节点创建
│   ├── operations.cj 链表操作/增删改/遍历/比较/复制
│   ├── print.cj      打印器
│   ├── numparse.cj   数字字符串解析
│   ├── pointer.cj    JSON Pointer (RFC 6901)
│   ├── patch.cj      JSON Patch (RFC 6902) / MergePatch (RFC 7396) / Sort
│   ├── fuzz.cj       模糊测试入口
│   └── demo.cj       端到端功能验证
└── cjpm.toml        仓颉包管理清单 (统一管理)
```

## 移植关键决策

1. **C 双向指针链表 → Cangjie class + 引用**: 保留 `child/next/prev` 双向链表语义
2. **递归下降解析器**: 仓颉 1.0.5 无正则/解析器生成器, 手写 parse_value/parse_object/parse_array/parse_string/parse_number
3. **手动数字解析**: 避免 `Float64.parse` 在包内被遮蔽的编译问题
4. **enum case 关键字避让**: `True/False/Null/Invalid` → `TTrue/TFalse/TNull/TInvalid`
5. **`type` 关键字避让**: `node.type` → `node.nodeType`
