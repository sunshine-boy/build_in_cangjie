package markdown4cj_ext_strikethrough

import markdown4cj_core.{AbstractMarkdownPlugin, VisitorBuilder, SpansFactoryBuilder}

// StrikethroughPlugin — 移植自 StrikethroughPlugin.java
public class StrikethroughPlugin <: AbstractMarkdownPlugin {
    public init() {}
    
    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 注册删除线节点处理器
    }
    
    public override func configureSpansFactory(builder: SpansFactoryBuilder): Unit {
        // 注册删除线 Span 工厂
    }
}
