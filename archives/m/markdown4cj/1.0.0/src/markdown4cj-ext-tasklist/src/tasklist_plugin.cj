package markdown4cj_ext_tasklist

import markdown4cj_core.{AbstractMarkdownPlugin, VisitorBuilder}

// TaskListPlugin — 移植自 TaskListPlugin.java
public class TaskListPlugin <: AbstractMarkdownPlugin {
    public init() {}
    
    public override func configureVisitor(builder: VisitorBuilder): Unit {
        // 注册任务列表节点处理器
    }
}
