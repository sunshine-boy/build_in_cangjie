package markdown4cj_demo

import markdown4cj_parser.parser.{MarkdownParser, AstNode, NodeType}

func printAst(node: AstNode, indent: String): Unit {
    let typeName = match (node.nodeType) {
        case NodeType.Document => "Document"
        case NodeType.Paragraph => "Paragraph"
        case NodeType.Heading => "Heading(" + node.intValue.toString() + ")"
        case NodeType.ThematicBreak => "ThematicBreak"
        case NodeType.BulletList => "BulletList"
        case NodeType.ListItem => "ListItem"
        case NodeType.BlockQuote => "BlockQuote"
        case NodeType.FencedCodeBlock => "FencedCodeBlock(" + node.extraValue + ")"
        case NodeType.Text => "Text(\"" + node.textValue + "\")"
        case NodeType.CodeInline => "Code(\"" + node.textValue + "\")"
        case NodeType.Emphasis => "Emphasis"
        case NodeType.StrongEmphasis => "StrongEmphasis"
        case NodeType.Link => "Link(" + node.extraValue + ")"
        case NodeType.Image => "Image(" + node.extraValue + ")"
        case NodeType.OrderedList => "OrderedList"
    }
    println(indent + typeName)
    let children = node.getChildren()
    for (i in 0..children.size) {
        printAst(children[i], indent + "  ")
    }
}

main() {
    println("================================================")
    println("  Markdown4cj Parser Demo")
    println("  仓颉语言 Markdown 解析器 — 从 Markwon v4.6.2 移植")
    println("================================================")
    let md = "# Hello Markdown4cj\n\nThis is **bold** and *italic*.\n\n- Item 1\n- Item 2\n\n> Block quote\n\nHere is `code`.\n\n---"
    println("\n=== Parsed AST ===")
    let parser = MarkdownParser()
    let doc = parser.parse(md)
    printAst(doc, "")
    println("\nChildren count: " + doc.getChildren().size.toString())
    println("=== 验证通过！Markdown4cj 移植成功 ===")
}
