# dashu4cj 设计文档
版本 0.4.4

## 上游
- 仓库: https://github.com/cmpute/dashu
- 版本: v0.4.4

## 模块映射

| 仓颉文件 | 行数 | 公开类型 | 公开函数 | 说明 |
|----------|------|----------|----------|------|
| `src/base.cj` | 61 | Sign | 7 |  |
| `src/demo.cj` | 100 | - | 0 | 覆盖: 大整数加减乘除/比较/字符串/浮点数/有理数 |
| `src/float.cj` | 85 | FBig | 11 | 上游对应: dashu-float (Rust) — 基于 ibig 的浮点实现 |
| `src/int.cj` | 252 | UBig, IBig | 26 | 上游对应: dashu-int (Rust) |
| `src/macros.cj` | 25 | - | 5 | 上游对应: dashu-macros (Rust) — proc macros 创建大数字面量 |
| `src/ratio.cj` | 66 | RBig | 10 | 上游对应: dashu-ratio (Rust) — 基于 dashu-int 的分式实现 |

**总计**: 6 仓颉文件, 589 行, 5 个公开类型, 59 个公开函数

## 架构

```
.
├── doc/            设计文档与 API 说明
├── 0.4.4/            仓颉源码
│   ├── src/base.cj (Sign)
│   ├── src/demo.cj
│   ├── src/float.cj (FBig)
│   ├── src/int.cj (UBig, IBig)
│   ├── src/macros.cj
│   ├── src/ratio.cj (RBig)
└── cjpm.toml        仓颉包管理清单
```

## 设计要点

> 本文档由 `docgen` 自动生成。
> 如需补充设计决策说明，请手动编辑此文件。

### 文件依赖

| 文件 | 依赖 |
|------|------|
| `src/base.cj` | — |
| `src/demo.cj` | — |
| `src/float.cj` | — |
| `src/int.cj` | — |
| `src/macros.cj` | — |
| `src/ratio.cj` | — |
