package markdown4cj_core

import std.collection.ArrayList

// 文本样式枚举
public enum StyleType {
    | Bold
    | Italic
    | Strikethrough
    | Code
    | Link
    | Image
    | Heading
    | BlockQuote
    | CodeBlock
    | ListItem
    | OrderedListItem
    | ThematicBreak
    | Paragraph
    | SubScript
    | SuperScript
    | Underline
}

// 文本样式范围
public class TextStyleSpan {
    public var start: Int64
    public var end: Int64
    public var styleType: StyleType
    public var extra: String       // Link URL, Heading level, etc.
    public var color: String       // Optional color
    public var fontSize: Int64     // Optional font size
    
    public init(start: Int64, end: Int64, styleType: StyleType) {
        this.start = start
        this.end = end
        this.styleType = styleType
        this.extra = ""
        this.color = ""
        this.fontSize = 0
    }
}

// SpannableBuilder — 带样式的文本构建器，移植自 SpannableBuilder.java
public class SpannableBuilder {
    var text: StringBuilder
    var spans: ArrayList<TextStyleSpan>
    
    public init() {
        this.text = StringBuilder()
        this.spans = ArrayList<TextStyleSpan>()
    }
    
    public func append(s: String): SpannableBuilder {
        text.append(s)
        this
    }
    
    public func appendChar(c: Rune): SpannableBuilder {
        text.append(String(c))
        this
    }
    
    public func length(): Int64 {
        text.length
    }
    
    public func setSpan(start: Int64, end: Int64, styleType: StyleType): Unit {
        let span = TextStyleSpan(start: start, end: end, styleType: styleType)
        spans.add(span)
    }
    
    public func setSpanWithExtra(start: Int64, end: Int64, styleType: StyleType, extra: String): Unit {
        let span = TextStyleSpan(start: start, end: end, styleType: styleType)
        span.extra = extra
        spans.add(span)
    }
    
    public func getText(): String {
        text.toString()
    }
    
    public func getSpans(): ArrayList<TextStyleSpan> {
        spans
    }
    
    public func clear(): Unit {
        text = StringBuilder()
        spans.clear()
    }
    
    public func toString(): String {
        text.toString()
    }
}
