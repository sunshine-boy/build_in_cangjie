package markdown4cj_recycler

import markdown4cj_core.{MarkdownPlugin, AbstractMarkdownPlugin, SpannableBuilder}
import std.collection.ArrayList

// MarkwonAdapter — 移植自 MarkwonAdapter.java
// 用于列表渲染的适配器
public class MarkdownAdapter {
    var entries: ArrayList<AdapterEntry>
    
    public init() {
        this.entries = ArrayList<AdapterEntry>()
    }
    
    public func addEntry(entry: AdapterEntry): Unit {
        entries.add(entry)
    }
}

// 适配器条目
public class AdapterEntry {
    public var entryType: String
    public var layoutId: Int64
    
    public init(entryType: String, layoutId: Int64) {
        this.entryType = entryType
        this.layoutId = layoutId
    }
}
