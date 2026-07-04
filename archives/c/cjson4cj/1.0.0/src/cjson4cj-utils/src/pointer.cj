// cjson4cj-utils: JSON Pointer (RFC 6901)
// 上游对应: cJSON_Utils.c
//   cJSONUtils_GetPointer, cJSONUtils_GetPointerCaseSensitive,
//   cJSONUtils_FindPointerFromObjectTo

package cjson4cj_utils

import cjson4cj_core.*
import std.collection.ArrayList

// 本地 rune→Int64 (core 包 runeToInt 非 public)
func ptrRuneToInt(r: Rune): Int64 {
    match (r as Int64) { case Some(v) => v; case None => 0 }
}

// 手动整数解析 (避免 Int64.parse 遮蔽)
func ptrParseInt(s: String): ?Int64 {
    let arr = s.toRuneArray()
    var i: Int64 = 0
    let n: Int64 = arr.size
    var sign: Int64 = 1
    var v: Int64 = 0
    var hasDigit = false
    if (n > 0 && arr[0] == r'-') { sign = -1; i = 1 }
    while (i < n) {
        if (arr[i] >= r'0' && arr[i] <= r'9') {
            v = v * 10 + (ptrRuneToInt(arr[i]) - ptrRuneToInt(r'0'))
            hasDigit = true
        } else { return None }
        i++
    }
    if (hasDigit) { Some(sign * v) } else { None }
}

// 按 pointer 取节点 (对应 cJSONUtils_GetPointer, 大小写不敏感)
public func getPointer(obj: ?JsonNode, pointer: String): ?JsonNode {
    getPointerCaseSensitive(obj, toLower(pointer))
}

// 大小写敏感版 (对应 cJSONUtils_GetPointerCaseSensitive)
public func getPointerCaseSensitive(obj: ?JsonNode, pointer: String): ?JsonNode {
    if (pointer == "" || pointer == "/") { return obj }
    if (!pointer.startsWith("/")) { return None }
    var cur = obj
    // 拆分路径段
    var segs = ArrayList<String>()
    var sb = StringBuilder()
    var iter = pointer.toRuneArray()
    var i = 1 // 跳过开头 '/'
    while (i < iter.size) {
        let c = iter[i]
        if (c == r'/') {
            segs.add(sb.toString())
            sb = StringBuilder()
        } else if (c == r'~') {
            // ~0 → '/', ~1 → '/'  (注意: ~0 是 '/' 的转义, ~1 是 '/' 的转义)
            if (i + 1 < iter.size) {
                if (iter[i + 1] == r'0') { sb.append(r'~'); i++ }
                else if (iter[i + 1] == r'1') { sb.append(r'/'); i++ }
                else { sb.append(r'~') }
            } else { sb.append(r'~') }
        } else {
            sb.append(c)
        }
        i++
    }
    segs.add(sb.toString())
    // 逐段下行
    for (seg in segs) {
        if (let Some(n) <- cur) {
            if (n.nodeType == TArray) {
                // 数字索引
                match (ptrParseInt(seg)) {
                    case Some(v) => cur = getArrayItem(n, v)
                    case None => return None
                }
            } else if (n.nodeType == TObject) {
                cur = getObjectItemCaseSensitive(n, seg)
            } else { return None }
        } else { return None }
    }
    cur
}

// 反向: 从 object 找到指向 target 的 pointer 字符串
// (对应 cJSONUtils_FindPointerFromObjectTo)
public func findPointerFromObjectTo(obj: ?JsonNode, target: ?JsonNode): String {
    let o = match (obj) { case Some(o) => o; case None => return "" }
    let t = match (target) { case Some(t) => t; case None => return "" }
    findPointerHelper(o, t, "")
}

func findPointerHelper(node: JsonNode, target: JsonNode, prefix: String): String {
    if (node == target) { return prefix }
    if (node.nodeType == TArray) {
        var i: Int64 = 0
        var cur = node.child
        while (let Some(c) <- cur) {
            let r = findPointerHelper(c, target, "${prefix}/${i}")
            if (r != "") { return r }
            i++
            cur = c.next
        }
    } else if (node.nodeType == TObject) {
        var cur = node.child
        while (let Some(c) <- cur) {
            let escaped = escapePointerSeg(c.key)
            let r = findPointerHelper(c, target, "${prefix}/${escaped}")
            if (r != "") { return r }
            cur = c.next
        }
    }
    ""
}

// 路径段转义 (RFC 6901: ~ → ~0, / → ~1)
func escapePointerSeg(seg: String): String {
    var sb = StringBuilder()
    var iter = seg.runes()
    while (let Some(c) <- iter.next()) {
        match (c) {
            case r'~' => sb.append("~0")
            case r'/' => sb.append("~1")
            case _ => sb.append(c)
        }
    }
    sb.toString()
}
