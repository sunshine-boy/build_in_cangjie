package markdown4cj_ext_tables

import markdown4cj_core.{MarkdownPlugin, AbstractMarkdownPlugin, MarkdownVisitor, SpannableBuilder, StyleType}
import markdown4cj_parser.parser.{AstNode, NodeType}

// TablePlugin — 移植自 TablePlugin.java
public class TablePlugin <: AbstractMarkdownPlugin {
    public init() { super.`init`() }
    
    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 注册表格节点处理器
    }
}
