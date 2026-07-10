// HttpUtil.cj — 自动翻译
// 源: org.bouncycastle.est.HttpUtil
// 模块: bouncycastle::est

use std::collection
use std::io

class HttpUtil {

    public func consumeAlpha(): String {
    while (p < src.size)            {
                char c = src[p];
                if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
        p++
        }
                else
                {                    break
        }
    }
    let s: String = src.slice(last, p)
    last = p
    return s
    }

    public func skipWhiteSpace() {
    while (p < src.size && (src[p] < 33)) {
        p++
    }
    last = p
    }

    public func consumeIf(c: Rune): Bool {
    if (p < src.size && src[p] == c) {
        p++;
                return true
    }
    return false
    }

    public func consumeUntil(c: Rune): String {
    while (p < src.size && (src[p] != c)) {
        p++
    }
    let s: String = src.slice(last, p)
    last = p
    return s
    }

    public func discard() {
    last = p
    }

    public func getFirstValue(key: String): String {
    let j: Array<String> = getValues(key)
    if (j != null && j.size > 0) {
        return j[0]
    }
    return null
    }

    public func getFirstValueOrEmpty(key: String): String {
    let j: Array<String> = getValues(key)
    if (j != null && j.size > 0) {
        return j[0]
    }
    return ""
    }

    public func getValues(key: String): Array<String> {
    key = actualKey(key)
    if (key == null) {
        return null
    }
    return get(key)
    }

    public func actualKey(header: String): String {
    if (containsKey(header)) {
        return header
    }
    var it = keySet().iterator()
    while (it.hasNext()) {
        it.next()
        if (header.equalsIgnoreCase(k)) {
            return k
        }
        )            {
                String k = (String
    }
    return null
    }

    public func hasHeader(header: String): Bool {
    return actualKey(header) != null
    }

    public func set(key: String, value: String) {
    put(key, new String[]{value}
    )
    }

    public func add(key: String, value: String) {
    put(key, append(get(key), value))
    }

    public func ensureHeader(key: String, value: String) {
    if (!containsKey(key))            {
                set(key, value) {
    }
    }

    public func clone(): Any {
    let n: Headers = Headers()
    var it = entrySet().iterator()
    while (it.hasNext()) {
        it.next()
        n.put((String)v.getKey(), copy((String[])v.getValue()))
        )            {
                Map.Entry v = (Map.Entry
    }
    return n
    }

    public func copy(vs: Array<String>): Array<String> {
    let rv: Array<String> = Array<String>(vs.size)
    Array::copyOf(vs,  rv.size)
    return rv
    }

    static public func append(a: Array<String>, b: String): Array<String> {
    if (a == null) {
        return [b]
    }
    let length: Int64 = a.size
    let result: Array<String> = Array<String>(length + 1)
    Array::copyOf(a,  length)
    result[length] = b
    return result
    }

}