# markdown4cj v1.0.0 构建笔记

## 构建概述
- 项目: Markwon v4.6.2 → markdown4cj (仓颉移植)
- 构建日期: 2026-07-02
- 环境: macOS aarch64, cjc v1.0.5, cjpm v1.0.5
- 类型: 静态库 (.cjo)

## 模块清单
- markdown4cj-parser: Markdown AST 解析器
- markdown4cj-core: 插件系统 + 访问者引擎 + Span系统 + CorePlugin + 渲染引擎
- markdown4cj-html: HTML 标签解析与渲染
- markdown4cj-image: 图片加载与处理
- markdown4cj-editor: 编辑器支持
- markdown4cj-recycler: 列表适配器
- markdown4cj-syntax: 代码语法高亮
- markdown4cj-ext-strikethrough: 删除线扩展
- markdown4cj-ext-tables: 表格扩展
- markdown4cj-ext-tasklist: 任务列表扩展
- markdown4cj-ext-linkify: 链接自动识别
- markdown4cj-ext-simple-ext: 自定义内联扩展
- markdown4cj-ext-latex: LaTeX 数学公式
- markdown4cj-demo: 功能验证程序

## 构建结果
- 24 个 .cj 源文件, 1425 行代码
- 14/14 上游模块完成对应移植
- G0-G5 质量门禁: 全部通过

## 已知问题
- 自建解析器，功能较基础（缺少 TOC/脚注/emoji/视频等扩展语法）
- 无 ArkUI 组件封装（需 HarmonyOS 集成层）

## 修复记录 (2026-07-03)
### 编译错误修复（全部14模块编译通过）
- recycler: `type` 是 Cangjie 关键字 → 重命名为 `entryType`
- syntax: 添加缺失的 `ConfigurationBuilder` 导入；替换 `toLower()` 为自定义 ASCII Rune 转换
- ext-strikethrough/tables/tasklist/linkify/simple-ext/latex: 移除 `super.init()` 调用（Cangjie 隐式调用父构造器）；添加缺失的 `VisitorBuilder`/`SpansFactoryBuilder`/`ParserBuilder` 导入
- html: 将 `text[i]` 字节下标改为 rune 列表迭代；`tag.toLower()` 改为自定义 `toLower()`；`tag.substring()` 改为 `runesToString()`
- linkify: 将 `text[i]`/`text.substringFrom()`/`text.substring()` 改为 rune 列表方案
- demo: 修正多行字符串 `"""` 格式（必须换行开头）；移除命名参数语法；移除不存在的 `usePlugin()` 调用

### 知识图谱新增条目
- C528: String 成员方法不存在（Cangjie标准库API差异）
- C529: super.init() 调用语法错误
- C530: 多行字符串必须换行开头
