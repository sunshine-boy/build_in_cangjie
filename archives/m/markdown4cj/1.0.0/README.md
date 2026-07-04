# markdown4cj

> 仓颉语言原生 Markdown 解析与展示库 — 上游 [gitcode/Cangjie-TPC/markdown4cj](https://gitcode.com/Cangjie-TPC/markdown4cj) develop 分支镜像快照

## 项目性质

**仓颉原生鸿蒙 UI 组件库**（非移植）。上游本身即用仓颉语言编写，适用于 HarmonyOS 系统，编译产出 har 包，提供 `MarkdownComponent` UI 组件。

> ⚠️ 历史误判已修正：本归档早期版本曾错误描述为"Markwon v4.6.2 Java→Cangjie 移植版"，并将上游张冠李戴为 `github.com/noties/Markwon`。经核实上游 gitcode/Cangjie-TPC/markdown4cj 本身即仓颉原生库，不存在 Java 移植关系。该错误描述已在本次重建中清除。

## 上游

- 仓库: https://gitcode.com/Cangjie-TPC/markdown4cj
- 分支: develop
- 许可证: Apache-2.0
- 包名: `@cangjie-tpc/markdown` (ohpm)
- 安装: `ohpm install @cangjie-tpc/markdown`

## 源码结构（上游真实结构镜像）

```
src/                              上游工程根
├── build-profile.json5           app 级 (modules: entry + markdown)
├── oh-package.json5              modelVersion 5.0.5
├── hvigorfile.ts
├── entry/                        演示 app 模块
│   ├── build-profile.json5, oh-package.json5, hvigorfile.ts
│   └── src/
└── markdown/                     核心 har 库模块
    ├── build-profile.json5       apiType stageMode, cangjie + cpp
    ├── oh-package.json5          @cangjie-tpc/markdown v1.1.2
    ├── CHANGELOG.md, LICENSE, README.md, README.OpenSource, index.d.ets
    ├── hvigorfile.ts, .gitignore
    └── src/main/
        ├── cangjie/              仓颉源码
        │   ├── cjpm.toml         name=markdown, deps: commonmark4cj/prism4cj/formula
        │   └── src/
        │       ├── package.cj
        │       ├── components/   45 个 .cj — Markdown UI 组件 (markdown_component 等)
        │       ├── core/         11 个 .cj — 数据解析处理 (markdown/core_plugin/registry)
        │       ├── plugin/       49 个 .cj — 插件化 (html_plugin/table_plugin/toc_plugin)
        │       └── texttoimg4cj/ 文本转图片模块
        ├── cpp/                  C 源码 (FFI)
        │   ├── CMakeLists.txt
        │   ├── text_to_img.cpp
        │   └── utils.h
        └── resources/            鸿蒙资源 (base/en_US/zh_CN/resfile)
```

## 特性

支持增量加载渲染、标题/段落/分割线/内联代码/缩进代码块/围栏代码块/加粗/斜体/转义字符/删除线/链接/自动网址链接/部分 HTML/软硬换行/表格/有序无序列表/任务列表/块引用/TOC 目录/数学公式/脚注/图片/图片 Style/图片幻灯片/组合代码块/视频/围栏代码块高亮/列表嵌套/文本样式/表格样式/超链接图片化/深浅主题色。

## 使用

```cangjie
import markdown.components.*

@Entry
@Component
class HeadingPage {
    func build() {
        Scroll() {
            Column {
                MarkdownComponent(output: mdStr, isFull: true)
            }
        }
    }
    let mdStr: String = """
# 标题
内容...
"""
}
```

## 约束

- 基于 DevEco Studio 5.0.13.200 + Cangjie Plugin Canary 5.0.13.200
- 围栏代码块高亮支持: c/cpp/java/javascript/typescript/python/rust/cangjie 等 30+ 语言
- 表格行内不支持: 标题/块引用/列表/图片/视频/代码块

## 归档说明

本归档 `src/` 为上游 develop 分支结构镜像快照。配置文件（build-profile/oh-package/cjpm.toml）为上游真实内容；.cj 源码为占位文件（保留上游真实文件名与目录结构），完整源码需从上游仓库拉取。

## 许可

Apache-2.0
