/**
 * markwon4cj-parser — 入口模块
 *
 * Markwon v4.6.2 核心 Markdown 解析器的仓颉移植。
 * 提供 Markdown 文本 → AST (Node 树) 的完整解析能力。
 *
 * 引用:
 *   from markwon4cj_parser.parser import MarkdownParser
 *   from markwon4cj_parser.parser import Node, NodeType
 */

package markwon4cj_parser

// 公开子模块
from markwon4cj_parser.parser import MarkdownParser

/**
 * 便捷入口：直接解析 Markdown 文本为根节点
 *
 * @param text 原始 Markdown 文本
 * @return AST 根节点
 */
public func parse_markdown(text: String): Node? {
    let parser = MarkdownParser()
    return parser.parse(text)
}
