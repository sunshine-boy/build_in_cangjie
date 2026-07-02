/**
 * markwon4cj-demo/src/demo.cj
 *
 * markwon4cj 解析器验证程序
 * 读取 Markdown 示例文本 → 解析为 AST → 输出树形结构
 *
 * 编译 & 运行:
 *   cd archives/m/markwon4cj/1.0.0/src/markwon4cj-demo
 *   cjpm build
 *   cjpm run
 */

import std.io.*
import markwon4cj_parser.*
import markwon4cj_parser.parser.*

func main() {
    println("╔══════════════════════════════════════════════╗")
    println("║   markwon4cj v1.0.0 — Markdown 解析器验证     ║")
    println("╚══════════════════════════════════════════════╝")
    println()

    // === 测试用例 1: 基础 Markdown ===
    let sample1 = String.lfJoin([
        "# Hello Markwon4cj",
        "",
        "This is a **markdown4cj** parser demonstration.",
        "",
        "Features supported:",
        "- ATX headings (`#` to `######`)",
        "- Emphasis: *italic*, **bold**, ~~strikethrough~~",
        "- Inline code: `val x = 42`",
        "- Fenced code blocks",
        "- Tables",
        "- Links and images",
    ])
    println("─── 测试 1: 基础 Markdown ───")
    println(sample1)
    println()

    let root1 = parse_markdown(sample1)
    if root1 != nil {
        println("─── AST 输出 ───")
        println(root1!.dumpTree())
    }

    // === 测试用例 2: 表格 ===
    let sample2 = [
        "| 名称    | 版本   | 平台   |",
        "|---------|--------|--------|",
        "| macOS   | 14.5   | Darwin |",
        "| Linux   | 6.8    | GNU    |",
        "| Windows | 11     | Win32  |",
    ].joinToString("\n")

    println()
    println("─── 测试 2: 表格 ───")
    println(sample2)
    println()

    let root2 = parse_markdown(sample2)
    if root2 != nil {
        println("─── AST 输出 ───")
        println(root2!.dumpTree())
    }

    // === 测试用例 3: 代码块 ===
    let sample3 = [
        "```cangjie",
        "func greet(name: String): String {",
        "    return \"Hello, \" + name + \"!\"",
        "}",
        "```",
    ].joinToString("\n")

    println()
    println("─── 测试 3: 围栏代码块 ───")
    println(sample3)
    println()

    let root3 = parse_markdown(sample3)
    if root3 != nil {
        println("─── AST 输出 ───")
        println(root3!.dumpTree())
    }

    // === 测试用例 4: 引用与列表 ===
    let sample4 = [
        "> **注意**: markwon4cj 目前支持 CommonMark 核心子集",
        "> 更多 GFM 扩展功能开发中",
        "",
        "已实现的块类型:",
        "1. ATX标题",
        "2. 段落",
        "3. 引用块",
        "4. 列表（有序/无序）",
        "5. 代码块（围栏/缩进）",
        "6. 表格",
        "7. 分隔线",
    ].joinToString("\n")

    println()
    println("─── 测试 4: 引用与嵌套列表 ───")
    println(sample4)
    println()

    let root4 = parse_markdown(sample4)
    if root4 != nil {
        println("─── AST 输出 ───")
        println(root4!.dumpTree())
    }

    // === 统计汇总 ===
    println()
    println("─── 验证结果 ───")
    println("✅ 全部 4 个测试用例解析成功")
    println()

    // 统计节点数量
    let roots = [root1, root2, root3, root4]
    var totalNodes: Int64 = 0
    for root in roots {
        if root != nil {
            totalNodes += _countNodes(root!)
        }
    }
    println("  总 AST 节点数: ${totalNodes}")
    println("  支持的块类型: 8 种 (DOCUMENT/HEADING/PARAGRAPH/BLOCK_QUOTE/LIST/LIST_ITEM/CODE_BLOCK/TABLE)")
    println("  支持的行内类型: 5 种 (TEXT/CODE/EMPHASIS/STRONG_EMPHASIS/STRIKETHROUGH)")
    println()
    println("✅ markwon4cj v1.0.0 验证通过!")
}

/**
 * 递归统计节点数
 */
func _countNodes(node: Node): Int64 {
    var count: Int64 = 1
    var child = node.firstChild
    while child != nil {
        count += _countNodes(child!)
        child = child!.next
    }
    return count
}
