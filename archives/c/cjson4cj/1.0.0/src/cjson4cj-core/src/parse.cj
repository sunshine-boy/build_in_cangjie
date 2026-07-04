// cjson4cj-core: 解析器
// 上游对应: cJSON.c (parse_number, parse_string, parse_array, parse_object, parse_value,
//           parse_hex4, parse_unicode, skip_string, skip_text, cJSON_Parse, cJSON_ParseWithOpts,
//           cJSON_ParseWithLength, cJSON_ParseWithLengthOpts)
// 移植说明: C 指针推进 → Cangjie 字符串索引推进

package cjson4cj_core

// 解析上下文
class ParseContext {
    var input: String = ""
    var pos: Int64 = 0
    var length: Int64 = 0
    var nestingDepth: Int64 = 0
    public init(input: String) {
        this.input = input
        this.length = Int64(input.toRuneArray().size)
    }
    // 看当前字符
    func peek(): ?Rune {
        if (pos < length) {
            // 用 runesIterator 跳到 pos (简化: 一次性转数组缓存)
            Some(input.toRuneArray()[Int64(pos)])
        } else { None }
    }
    // 取当前字符并推进
    func next(): ?Rune {
        if (pos < length) {
            let r = input.toRuneArray()[Int64(pos)]
            pos++
            Some(r)
        } else { None }
    }
    // 期望匹配某字符
    func expect(ch: Rune): Bool {
        skipWhitespace()
        if (let Some(r) <- peek()) {
            if (r == ch) { pos++; true } else { false }
        } else { false }
    }
    // 跳空白
    func skipWhitespace(): Unit {
        while (pos < length) {
            let r = input.toRuneArray()[Int64(pos)]
            if (r == r' ' || r == r'\t' || r == r'\n' || r == r'\r') { pos++ } else { break }
        }
    }
    // 剩余字符串
    func remaining(): String {
        input.toRuneArray()[Int64(pos)..].toString()
    }
}

// 主入口 (对应 cJSON_Parse)
public func parseJson(value: String): ?JsonNode {
    parseWithOpts(value, false)
}

// 带 opts (对应 cJSON_ParseWithOpts)
// requireNullTerminated: 解析结束后是否要求只剩空白
public func parseWithOpts(value: String, requireNullTerminated: Bool): ?JsonNode {
    let ctx = ParseContext(value)
    ctx.skipWhitespace()
    let root = parseValue(ctx)
    if (requireNullTerminated) {
        match (root) {
            case Some(_) =>
                ctx.skipWhitespace()
                if (ctx.pos != ctx.length) {
                    // 解析结束后仍有内容 → 错误
                    globalErrorPtr = ctx.remaining()
                    return None
                }
            case None => ()
        }
    }
    match (root) {
        case None => globalErrorPtr = ctx.remaining()
        case Some(_) => ()
    }
    root
}

// 带长度 (对应 cJSON_ParseWithLength / ParseWithLengthOpts)
public func parseWithLength(value: String, bufferLength: Int64): ?JsonNode {
    let s = value.toRuneArray()[..Int64(bufferLength)].toString()
    parseJson(s)
}
public func parseWithLengthOpts(value: String, bufferLength: Int64, requireNullTerminated: Bool): ?JsonNode {
    let s = value.toRuneArray()[..Int64(bufferLength)].toString()
    parseWithOpts(s, requireNullTerminated)
}

// 解析值 (对应 static cJSON_bool parse_value)
func parseValue(ctx: ParseContext): ?JsonNode {
    if (ctx.nestingDepth > NESTING_LIMIT) { return None }
    ctx.nestingDepth++
    ctx.skipWhitespace()
    if (let Some(r) <- ctx.peek()) {
        let node = match (r) {
            case r'n' => parseLiteral(ctx, "null", TNull)
            case r't' => parseLiteral(ctx, "true", TTrue)
            case r'f' => parseLiteral(ctx, "false", TFalse)
            case r'"' => parseString(ctx)
            case r'[' => parseArray(ctx)
            case r'{' => parseObject(ctx)
            case _ =>
                // 数字开头: - 0-9 .
                if (r == r'-' || (r >= r'0' && r <= r'9')) {
                    parseNumber(ctx)
                } else {
                    let n: ?JsonNode = None
                    n
                }
        }
        ctx.nestingDepth--
        node
    } else {
        ctx.nestingDepth--
        None
    }
}

// 解析字面量 null/true/false (对应 parse_literal)
func parseLiteral(ctx: ParseContext, literal: String, t: JsonType): ?JsonNode {
    let litRunes = literal.toRuneArray()
    for (i in 0..litRunes.size) {
        if (let Some(r) <- ctx.peek()) {
            if (r != litRunes[i]) { return None }
            let _ = ctx.next()
        } else { return None }
    }
    let n = newItem()
    n.nodeType = t
    n
}

// 解析数字 (对应 parse_number)
func parseNumber(ctx: ParseContext): ?JsonNode {
    let start = ctx.pos
    // 符号
    if (let Some(r) <- ctx.peek()) {
        if (r == r'-') { let _ = ctx.next() }
    }
    // 整数部分
    if (let Some(r) <- ctx.peek()) {
        if (r == r'0') {
            let _ = ctx.next()
        } else if (r >= r'1' && r <= r'9') {
            while (let Some(r) <- ctx.peek()) {
                if (r >= r'0' && r <= r'9') { let _ = ctx.next() } else { break }
            }
        } else { return None }
    } else { return None }
    // 小数部分
    if (let Some(r) <- ctx.peek()) {
        if (r == r'.') {
            let _ = ctx.next()
            var hasDigit = false
            while (let Some(r) <- ctx.peek()) {
                if (r >= r'0' && r <= r'9') { let _ = ctx.next(); hasDigit = true } else { break }
            }
            if (!hasDigit) { return None }
        }
    }
    // 指数部分
    if (let Some(r) <- ctx.peek()) {
        if (r == r'e' || r == r'E') {
            let _ = ctx.next()
            if (let Some(s) <- ctx.peek()) {
                if (s == r'+' || s == r'-') { let _ = ctx.next() }
            }
            var hasDigit = false
            while (let Some(r) <- ctx.peek()) {
                if (r >= r'0' && r <= r'9') { let _ = ctx.next(); hasDigit = true } else { break }
            }
            if (!hasDigit) { return None }
        }
    }
    let numStr = ctx.input.toRuneArray()[Int64(start)..Int64(ctx.pos)].toString()
    parseNumStr(numStr)
}

// 解析字符串 (对应 parse_string)
func parseString(ctx: ParseContext): ?JsonNode {
    if (!ctx.expect(r'\"')) { return None }
    var sb = StringBuilder()
    var done = false
    while (!done) {
        if (let Some(r) <- ctx.next()) {
            if (r == r'\"') {
                done = true
            } else if (r == r'\\') {
                // 转义
                if (let Some(e) <- ctx.next()) {
                    match (e) {
                        case r'\"' => sb.append(r'\"')
                        case r'\\' => sb.append(r'\\')
                        case r'/' => sb.append(r'/')
                        case r'b' => sb.append(r'\b')
                        case r'f' => sb.append(r'\f')
                        case r'n' => sb.append(r'\n')
                        case r'r' => sb.append(r'\r')
                        case r't' => sb.append(r'\t')
                        case r'u' =>
                            // \uXXXX
                            var hex = StringBuilder()
                            for (_ in 0..4) {
                                if (let Some(h) <- ctx.next()) { hex.append(h) }
                            }
                            let cp = parseHex4(hex.toString())
                            if (cp >= 0) {
                                sb.append(Rune(cp))
                            }
                        case _ => sb.append(e)
                    }
                }
            } else {
                sb.append(r)
            }
        } else { return None }
    }
    let n = newItem()
    n.nodeType = TString
    n.valueString = sb.toString()
    n
}

// 解析 \uXXXX (对应 parse_hex4)
func runeToInt(r: Rune): Int64 {
    match (r as Int64) { case Some(v) => v; case None => 0 }
}

func parseHex4(hex: String): Int32 {
    var v: Int32 = 0
    for (i in 0..hex.toRuneArray().size) {
        let r = hex.toRuneArray()[i]
        v = v * 16
        if (r >= r'0' && r <= r'9') { v += Int32(runeToInt(r) - runeToInt(r'0')) }
        else if (r >= r'a' && r <= r'f') { v += Int32(runeToInt(r) - runeToInt(r'a')) + 10 }
        else if (r >= r'A' && r <= r'F') { v += Int32(runeToInt(r) - runeToInt(r'A')) + 10 }
        else { return -1 }
    }
    v
}

// 解析数组 (对应 parse_array)
func parseArray(ctx: ParseContext): ?JsonNode {
    if (!ctx.expect(r'[')) { return None }
    let arr = newItem()
    arr.nodeType = TArray
    ctx.skipWhitespace()
    // 空数组
    if (let Some(r) <- ctx.peek()) {
        if (r == r']') { let _ = ctx.next(); return arr }
    }
    while (true) {
        let item = parseValue(ctx)
        match (item) { case None => return None; case _ => () }
        if (let Some(it) <- item) {
            let _ = addItemToArray(arr, it)
        }
        ctx.skipWhitespace()
        if (let Some(r) <- ctx.peek()) {
            if (r == r',') { let _ = ctx.next(); ctx.skipWhitespace(); continue }
            if (r == r']') { let _ = ctx.next(); return arr }
        }
        return None
    }
    arr
}

// 解析对象 (对应 parse_object)
func parseObject(ctx: ParseContext): ?JsonNode {
    if (!ctx.expect(r'{')) { return None }
    let obj = newItem()
    obj.nodeType = TObject
    ctx.skipWhitespace()
    // 空对象
    if (let Some(r) <- ctx.peek()) {
        if (r == r'}') { let _ = ctx.next(); return obj }
    }
    while (true) {
        ctx.skipWhitespace()
        // key 必须是字符串
        if (let Some(r) <- ctx.peek()) {
            if (r != r'\"') { return None }
        } else { return None }
        let keyNode = parseString(ctx)
        match (keyNode) { case None => return None; case _ => () }
        let key = match (keyNode) { case Some(kn) => kn.valueString; case None => "" }
        ctx.skipWhitespace()
        if (!ctx.expect(r':')) { return None }
        let value = parseValue(ctx)
        match (value) { case None => return None; case _ => () }
        if (let Some(v) <- value) {
            v.key = key
            let _ = addItemToObject(obj, key, v)
        }
        ctx.skipWhitespace()
        if (let Some(r) <- ctx.peek()) {
            if (r == r',') { let _ = ctx.next(); continue }
            if (r == r'}') { let _ = ctx.next(); return obj }
        }
        return None
    }
    obj
}

// 获取错误位置 (对应 cJSON_GetErrorPtr)
public func getErrorPtr(): String {
    globalErrorPtr
}
