package markdown4cj_core

import std.collection.ArrayList

// Markdown 主题 — 移植自 MarkwonTheme.java
public class MarkdownTheme {
    public var headingSizes: ArrayList<Int64>
    public var headingColors: ArrayList<String>
    public var codeBgColor: String
    public var codeTextColor: String
    public var linkColor: String
    public var linkUnderline: Bool
    public var blockQuoteColor: String
    public var blockQuoteWidth: Int64
    public var thematicBreakColor: String
    public var listItemColor: String
    public var emphasisItalic: Bool
    public var strongEmphasisBold: Bool
    public var paragraphSpacing: Int64
    public var headingSpacing: Int64
    public var codeBlockBgColor: String
    public var codeBlockTextColor: String
    
    public init() {
        this.headingSizes = ArrayList<Int64>()
        headingSizes.add(32); headingSizes.add(28); headingSizes.add(24)
        headingSizes.add(20); headingSizes.add(18); headingSizes.add(16)
        
        this.headingColors = ArrayList<String>()
        headingColors.add("#000000"); headingColors.add("#222222")
        headingColors.add("#333333"); headingColors.add("#444444")
        headingColors.add("#555555"); headingColors.add("#666666")
        
        this.codeBgColor = "#F5F5F5"
        this.codeTextColor = "#333333"
        this.linkColor = "#1E90FF"
        this.linkUnderline = true
        this.blockQuoteColor = "#E0E0E0"
        this.blockQuoteWidth = 4
        this.thematicBreakColor = "#CCCCCC"
        this.listItemColor = "#000000"
        this.emphasisItalic = true
        this.strongEmphasisBold = true
        this.paragraphSpacing = 8
        this.headingSpacing = 12
        this.codeBlockBgColor = "#F0F0F0"
        this.codeBlockTextColor = "#333333"
    }
}
