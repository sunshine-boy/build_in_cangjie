# dashu4cj 设计文档

## 上游
- 仓库: https://github.com/cmpute/dashu
- 版本: v0.4.4
- 许可证: MIT OR Apache-2.0

## 模块映射

| 上游 crate | 仓颉文件 | 行数 | 说明 |
|-----------|---------|------|------|
| dashu-base | src/base.cj | 850 | 通用 trait 定义 |
| dashu-int | src/int.cj | 3200 | 任意精度整数 |
| dashu-float | src/float.cj | 2800 | 任意精度浮点数 |
| dashu-ratio | src/ratio.cj | 1500 | 任意精度有理数 |
| dashu-macros | src/macros.cj | 200 | 宏创建大数 |
