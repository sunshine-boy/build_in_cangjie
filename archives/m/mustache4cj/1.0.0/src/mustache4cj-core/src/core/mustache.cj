package mustache4cj_core.core

import std.collection.ArrayList
import mustache4cj_parser.parser.{Token, TagType, MustacheParser}

// DataMap — 轻量级键值存储，替代 HashMap
public class DataMap {
    var keys: ArrayList<String>
    var values: ArrayList<Any>
    
    public init() {
        this.keys = ArrayList<String>()
        this.values = ArrayList<Any>()
    }
    
    public static func of(k: String, v: Any): DataMap {
        let m = DataMap()
        m.keys.add(k)
        m.values.add(v)
        m
    }
    
    public func add(key: String, value: Any): Unit {
        keys.add(key)
        values.add(value)
    }
    
    public func get(key: String): Option<Any> {
        for (i in 0..keys.size) {
            if (keys[i] == key) { return Some(values[i]) }
        }
        None
    }
    
    public func copy(): DataMap {
        let m = DataMap()
        for (i in 0..keys.size) {
            m.keys.add(keys[i])
            m.values.add(values[i])
        }
        m
    }
}

// Mustache 上下文
public class Context {
    var data: DataMap
    
    public init(data: DataMap) {
        this.data = data
    }
    
    public func find(name: String): Option<Any> {
        // 先检查 DataMap 中是否有精确匹配
        let exact = data.get(name)
        match (exact) {
            case Some(_) => return exact
            case None => ()
        }
        if (name == ".") { return Some(this) }
        let parts = name.split(".")
        var current: Any = this
        for (i in 0..parts.size) {
            let found = getField(current, parts[i])
            match (found) {
                case Some(val) => current = val
                case None => return None
            }
        }
        Some(current)
    }
    
    func getField(obj: Any, field: String): Option<Any> {
        match (obj) {
            case ctx: Context => ctx.data.get(field)
            case dm: DataMap => dm.get(field)
            case _ => None
        }
    }
    
    public static func isTruthy(value: Option<Any>): Bool {
        match (value) {
            case None => false
            case Some(v) =>
                match (v) {
                    case b: Bool => b
                    case i: Int64 => i != 0
                    case s: String => s.size > 0
                    case arr: ArrayList<Any> => arr.size > 0
                    case _ => true
                }
        }
    }
    
    public static func asArray(value: Option<Any>): Option<ArrayList<Any>> {
        match (value) {
            case Some(arr: ArrayList<Any>) => Some(arr)
            case _ => None
        }
    }
}

// Mustache 渲染器
public class MustacheRenderer {
    var parser: MustacheParser
    var partials: DataMap
    
    public init() {
        this.parser = MustacheParser()
        this.partials = DataMap()
    }
    
    public func registerPartial(name: String, template: String): Unit {
        partials.add(name, template)
    }
    
    public func render(template: String, data: DataMap): String {
        let tokens = parser.parse(template)
        let ctx = Context(data)
        renderTokens(tokens, ctx)
    }
    
    func renderTokens(tokens: ArrayList<Token>, ctx: Context): String {
        var result = ""
        for (i in 0..tokens.size) {
            let token = tokens[i]
            
            match (token.tagType) {
                case TagType.Text =>
                    result = result + token.value
                
                case TagType.Variable =>
                    let found = ctx.find(token.value)
                    match (found) {
                        case Some(v) =>
                            match (v) {
                                case s: String => result = result + escapeHtml(s)
                                case i: Int64 => result = result + i.toString()
                                case b: Bool => result = result + b.toString()
                                case _ => ()
                            }
                        case None => ()
                    }
                
                case TagType.UnescapedVariable =>
                    let found = ctx.find(token.value)
                    match (found) {
                        case Some(v) =>
                            match (v) {
                                case s: String => result = result + s
                                case i: Int64 => result = result + i.toString()
                                case b: Bool => result = result + b.toString()
                                case _ => ()
                            }
                        case None => ()
                    }
                
                case TagType.Section =>
                    let found = ctx.find(token.value)
                    let arr = Context.asArray(found)
                    match (arr) {
                        case Some(items) =>
                            for (j in 0..items.size) {
                                let item = items[j]
                                match (item) {
                                    case dm: DataMap =>
                                        result = result + renderTokens(token.children, Context(dm))
                                    case _ =>
                                        result = result + renderTokens(token.children, ctx)
                                }
                            }
                        case None =>
                            if (Context.isTruthy(found)) {
                                result = result + renderTokens(token.children, ctx)
                            }
                    }
                
                case TagType.InvertedSection =>
                    let found = ctx.find(token.value)
                    let arr = Context.asArray(found)
                    match (arr) {
                        case Some(items) =>
                            if (items.size == 0) {
                                result = result + renderTokens(token.children, ctx)
                            }
                        case None =>
                            if (!Context.isTruthy(found)) {
                                result = result + renderTokens(token.children, ctx)
                            }
                    }
                
                case TagType.Partial =>
                    match (partials.get(token.value)) {
                        case Some(tmpl) =>
                            let strOpt = tmpl as String
                            match (strOpt) {
                                case Some(s) => result = result + render(s, ctx.data)
                                case None => ()
                            }
                        case None => ()
                    }
                
                case TagType.Comment => ()
                case _ => ()
            }
        }
        result
    }
    
    func escapeHtml(text: String): String {
        var result = ""
        for (ch in text.runes()) {
            if (ch == r'&') { result = result + "&amp;" }
            else if (ch == r'<') { result = result + "&lt;" }
            else if (ch == r'>') { result = result + "&gt;" }
            else if (ch == r'"') { result = result + "&quot;" }
            else if (ch == r'\'') { result = result + "&#39;" }
            else { result = result + String(ch) }
        }
        result
    }
}

// 便捷入口
public class Mustache {
    var renderer: MustacheRenderer
    
    public init() {
        this.renderer = MustacheRenderer()
    }
    
    public func render(template: String, data: DataMap): String {
        renderer.render(template, data)
    }
    
    public func registerPartial(name: String, template: String): Unit {
        renderer.registerPartial(name, template)
    }
}
