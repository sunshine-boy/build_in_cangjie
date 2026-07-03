package markdown4cj_parser.parser

import std.collection.ArrayList

// 节点类型枚举
public enum NodeType {
    | Document | Paragraph | Heading | ThematicBreak | BulletList
    | OrderedList | ListItem | BlockQuote | FencedCodeBlock
    | Text | CodeInline | Emphasis | StrongEmphasis | Link | Image
}

// AST 节点
public class AstNode {
    public var nodeType: NodeType
    public var children: ArrayList<AstNode>
    public var textValue: String
    public var extraValue: String
    public var intValue: Int64

    public init(nodeType: NodeType) {
        this.nodeType = nodeType
        this.children = ArrayList<AstNode>()
        this.textValue = ""
        this.extraValue = ""
        this.intValue = 0
    }

    public func addChild(child: AstNode) { children.add(child) }
    public func getChildren(): ArrayList<AstNode> { children }
}

// 工厂函数
public func makeDocument(): AstNode { AstNode(NodeType.Document) }
public func makeParagraph(): AstNode { AstNode(NodeType.Paragraph) }
public func makeHeading(level: Int64): AstNode { let n = AstNode(NodeType.Heading); n.intValue = level; n }
public func makeThematicBreak(): AstNode { AstNode(NodeType.ThematicBreak) }
public func makeBulletList(): AstNode { AstNode(NodeType.BulletList) }
public func makeOrderedList(sn: Int64): AstNode { let n = AstNode(NodeType.OrderedList); n.intValue = sn; n }
public func makeListItem(): AstNode { AstNode(NodeType.ListItem) }
public func makeBlockQuote(): AstNode { AstNode(NodeType.BlockQuote) }
public func makeFencedCodeBlock(info: String, literal: String): AstNode { let n = AstNode(NodeType.FencedCodeBlock); n.textValue = literal; n.extraValue = info; n }
public func makeText(literal: String): AstNode { let n = AstNode(NodeType.Text); n.textValue = literal; n }
public func makeCodeInline(literal: String): AstNode { let n = AstNode(NodeType.CodeInline); n.textValue = literal; n }
public func makeEmphasis(): AstNode { AstNode(NodeType.Emphasis) }
public func makeStrongEmphasis(): AstNode { AstNode(NodeType.StrongEmphasis) }
public func makeLink(dest: String, title: String): AstNode { let n = AstNode(NodeType.Link); n.extraValue = dest; n.textValue = title; n }
public func makeImage(dest: String, title: String): AstNode { let n = AstNode(NodeType.Image); n.extraValue = dest; n.textValue = title; n }
