package markdown4cj_parser.parser

import std.collection.ArrayList

// Markdown AST Node - flat type with type tag
// Ported from Markwon v4.6.2 node system, adapted for Cangjie v1.0.5

public enum NodeType {
    | Document
    | Paragraph
    | Heading
    | ThematicBreak
    | BulletList
    | OrderedList
    | ListItem
    | BlockQuote
    | FencedCodeBlock
    | Text
    | CodeInline
    | Emphasis
    | StrongEmphasis
    | Link
    | Image
}

public class AstNode {
    public var nodeType: NodeType
    public var children: ArrayList<AstNode>
    public var textValue: String     // For Text, CodeInline, FencedCodeBlock.literal
    public var extraValue: String    // For Heading.level, Link.url, FencedCodeBlock.info, Image.url
    public var intValue: Int64       // For Heading.level, OrderedList.startNumber
    
    public init(nodeType: NodeType) {
        this.nodeType = nodeType
        this.children = ArrayList<AstNode>()
        this.textValue = ""
        this.extraValue = ""
        this.intValue = 0
    }
    
    public func addChild(child: AstNode) {
        children.add(child)
    }
    
    public func getChildren(): ArrayList<AstNode> {
        children
    }
}

// Factory functions
public func makeDocument(): AstNode {
    AstNode(NodeType.Document)
}

public func makeParagraph(): AstNode {
    AstNode(NodeType.Paragraph)
}

public func makeHeading(level: Int64): AstNode {
    let node = AstNode(NodeType.Heading)
    node.intValue = level
    node
}

public func makeThematicBreak(): AstNode {
    AstNode(NodeType.ThematicBreak)
}

public func makeBulletList(): AstNode {
    AstNode(NodeType.BulletList)
}

public func makeOrderedList(startNumber: Int64): AstNode {
    let node = AstNode(NodeType.OrderedList)
    node.intValue = startNumber
    node
}

public func makeListItem(): AstNode {
    AstNode(NodeType.ListItem)
}

public func makeBlockQuote(): AstNode {
    AstNode(NodeType.BlockQuote)
}

public func makeFencedCodeBlock(info: String, literal: String): AstNode {
    let node = AstNode(NodeType.FencedCodeBlock)
    node.textValue = literal
    node.extraValue = info
    node
}

public func makeText(literal: String): AstNode {
    let node = AstNode(NodeType.Text)
    node.textValue = literal
    node
}

public func makeCodeInline(literal: String): AstNode {
    let node = AstNode(NodeType.CodeInline)
    node.textValue = literal
    node
}

public func makeEmphasis(): AstNode {
    AstNode(NodeType.Emphasis)
}

public func makeStrongEmphasis(): AstNode {
    AstNode(NodeType.StrongEmphasis)
}

public func makeLink(destination: String, title: String): AstNode {
    let node = AstNode(NodeType.Link)
    node.extraValue = destination
    node.textValue = title
    node
}

public func makeImage(destination: String, title: String): AstNode {
    let node = AstNode(NodeType.Image)
    node.extraValue = destination
    node.textValue = title
    node
}
