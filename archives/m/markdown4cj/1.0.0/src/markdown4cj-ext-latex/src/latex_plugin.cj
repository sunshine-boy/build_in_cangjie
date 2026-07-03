package markdown4cj_ext_latex

import markdown4cj_core.{AbstractMarkdownPlugin, ParserBuilder, VisitorBuilder}

// JLatexMathPlugin — 移植自 JLatexMathPlugin.java
// LaTeX 数学公式渲染支持
public class LatexMathPlugin <: AbstractMarkdownPlugin {
    var blockBackgroundColor: String
    var inlineColor: String
    var fontSize: Int64
    
    public init() {
        this.blockBackgroundColor = "#F5F5F5"
        this.inlineColor = "#333333"
        this.fontSize = 16
    }
    
    public override func configureParser(builder: ParserBuilder): Unit {
        // 注册 $...$ 和 $$...$$ 解析器
    }
    
    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 注册数学公式节点处理器
    }
}
