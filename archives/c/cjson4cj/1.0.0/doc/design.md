# cjson4cj 设计文档
版本 1.0.0

## 上游
- 仓库: https://github.com/DaveGamble/cJSON
- 版本: v1.7.19

## 模块映射

| 仓颉文件 | 行数 | 公开类型 | 公开函数 | 说明 |
|----------|------|----------|----------|------|
| `demo.cj` | 88 | - | 0 | 覆盖: 解析 / 打印 / 类型判断 / 数组对象操作 / 复制 / 比较 / 工具模块 |
| `fuzz.cj` | 61 | - | 3 | 上游对应: fuzzing/afl.c, fuzzing/cjson_read_fuzzer.c, fuzzing/fu |
| `memory.cj` | 148 | MemHooks | 20 | 上游对应: cJSON.c (cJSON_New_Item, cJSON_Delete, cJSON_CreateNul |
| `numparse.cj` | 53 | - | 0 | 解析数字字符串为 JsonNode (对应 parse_number 的数值转换部分) |
| `operations.cj` | 386 | - | 38 | 上游对应: cJSON.c |
| `parse.cj` | 299 | - | 5 | 上游对应: cJSON.c (parse_number, parse_string, parse_array, pars |
| `patch.cj` | 378 | - | 11 | 上游对应: cJSON_Utils.c |
| `pointer.cj` | 118 | - | 3 | 上游对应: cJSON_Utils.c |
| `print.cj` | 177 | - | 4 | 上游对应: cJSON.c (print_value, print_string, print_string_ptr,  |
| `types.cj` | 127 | JsonType, JsonNode | 29 | 上游对应: cJSON.h (struct cJSON, cJSON_bool, 内部常量) |

**总计**: 10 仓颉文件, 1835 行, 3 个公开类型, 113 个公开函数

## 架构

```
.
├── doc/            设计文档与 API 说明
├── src/            仓颉源码
│   ├── demo.cj
│   ├── fuzz.cj
│   ├── memory.cj (MemHooks)
│   ├── numparse.cj
│   ├── operations.cj
│   ├── parse.cj
│   ├── patch.cj
│   ├── pointer.cj
│   ├── print.cj
│   ├── types.cj (JsonType, JsonNode)
└── cjpm.toml        仓颉包管理清单
```

## 设计要点

> 本文档由 `docgen` 自动生成。
> 如需补充设计决策说明，请手动编辑此文件。

### 文件依赖

> 注：以下依赖关系由 `docgen` 自动生成模板，实际文件间存在隐式依赖
>（如 `parse.cj` 依赖 `types.cj` 的 `JsonType`/`JsonNode` 定义）
> 当前版本仅记录直接编译依赖关系。

| 文件 | 依赖 |
|------|------|
| `demo.cj` | memory, operations, parse, print, patch, pointer |
| `fuzz.cj` | parse, memory |
| `memory.cj` | types |
| `numparse.cj` | types |
| `operations.cj` | types, memory |
| `parse.cj` | types, numparse, memory |
| `patch.cj` | types, pointer, operations |
| `pointer.cj` | types |
| `print.cj` | types, memory |
| `types.cj` | （无 — 基础类型定义） |
