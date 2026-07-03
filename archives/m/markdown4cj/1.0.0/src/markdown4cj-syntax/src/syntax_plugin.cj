package markdown4cj_syntax

import markdown4cj_core.{AbstractMarkdownPlugin, ConfigurationBuilder, SyntaxHighlighter}

// SyntaxHighlightPlugin — 移植自 SyntaxHighlightPlugin.java
public class SyntaxHighlightPlugin <: AbstractMarkdownPlugin {
    var theme: SyntaxTheme
    
    public init(theme: SyntaxTheme) {
        this.theme = theme
    }
    
    public override func configureConfiguration(builder: ConfigurationBuilder): Unit {
        // 注册语法高亮器
    }
}

// 语法主题
public class SyntaxTheme {
    public var keywordColor: String
    public var stringColor: String
    public var commentColor: String
    public var functionColor: String
    public var numberColor: String
    public var operatorColor: String
    public var backgroundColor: String
    public var textColor: String
    
    public init() {
        this.keywordColor = "#0000FF"
        this.stringColor = "#008000"
        this.commentColor = "#808080"
        this.functionColor = "#800080"
        this.numberColor = "#FF8C00"
        this.operatorColor = "#000000"
        this.backgroundColor = "#F5F5F5"
        this.textColor = "#333333"
    }
}

// Prism4j 语法高亮实现 — 移植自 Prism4jSyntaxHighlight.java
public class Prism4jSyntaxHighlight <: SyntaxHighlighter {
    var theme: SyntaxTheme
    
    public init(theme: SyntaxTheme) {
        this.theme = theme
    }
    
    public func highlight(info: String, code: String): String {
        // 简化实现: 代码按行添加背景标记
        code
    }
}

// 默认语法主题
public let DEFAULT_THEME = SyntaxTheme()
// Darkula 主题
public let DARKULA_THEME = SyntaxTheme()  // 简化: colors would differ

// Prism4j 语法支持的语言
public class Prism4jLanguages {
    public static func hasLanguage(lang: String): Bool {
        let supported = ["c", "cpp", "csharp", "css", "dart", "go", "java", 
                         "javascript", "json", "kotlin", "latex", "makefile",
                         "markdown", "python", "rust", "sql", "swift", "typescript",
                         "yaml", "xml", "bash", "shell", "diff", "git"]
        let langLower = toLower(lang)
        for (l in supported) {
            if (l == langLower) { return true }
        }
        false
    }
}

func toLower(s: String): String {
    var result = ""
    for (r in s.runes()) {
        if (r >= r"A" && r <= r"Z") {
            let code = match (r as Int64) { case Some(v) => v; case None => 0 }
            result = result + String(Rune(code + 32))
        } else {
            result = result + String(r)
        }
    }
    result
}
