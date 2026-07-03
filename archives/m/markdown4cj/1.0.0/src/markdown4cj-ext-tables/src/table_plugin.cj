package markdown4cj_ext_tables

import markdown4cj_core.{AbstractMarkdownPlugin, VisitorBuilder}

// TablePlugin — 移植自 TablePlugin.java
public class TablePlugin <: AbstractMarkdownPlugin {
    public init() {}
    
    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 注册表格节点处理器
    }
}
