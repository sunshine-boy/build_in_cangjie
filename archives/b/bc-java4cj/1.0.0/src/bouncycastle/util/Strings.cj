// Strings.cj — 自动翻译
// 源: org.bouncycastle.util.Strings
// 模块: bouncycastle::util

use bouncycastle::util::encoders::UTF8
use std::collection
use std::io
use std::security

class Strings {

    public func run(): Any {
    // the easy way
    // the easy way
    return env("line.separator")
    }

    static public func fromUTF8ByteArray(bytes: Array<Int8>): String {
    return fromUTF8ByteArray(bytes, 0, bytes.size)
    }

    static public func toUTF8ByteArray(string: String): Array<Int8> {
    return toUTF8ByteArray(string.toArray())
    }

    static public func toUpperCase(string: String): String {
    let changed: Bool = false
    let chars: Array<Rune> = string.toArray()
    var i = 0
    while (i != chars.size) {
        let ch: Rune = chars[i]
        if ('a' <= ch && 'z' >= ch)            {
                changed = true;
                chars[i] = (char)(ch - 'a' + 'A') {
        }
        i++
    }
    if (changed)        {
            return new String(chars) {
    }
    return string
    }

    static public func toLowerCase(string: String): String {
    let changed: Bool = false
    let chars: Array<Rune> = string.toArray()
    var i = 0
    while (i != chars.size) {
        let ch: Rune = chars[i]
        if ('A' <= ch && 'Z' >= ch)            {
                changed = true;
                chars[i] = (char)(ch - 'A' + 'a') {
        }
        i++
    }
    if (changed)        {
            return new String(chars) {
    }
    return string
    }

    static public func toByteArray(chars: Array<Rune>): Array<Int8> {
    let bytes: Array<Int8> = Array<Int8>(chars.size)
    var i = 0
    while (i != bytes.size) {
        bytes[i] = (byte)chars[i]
        i++
    }
    return bytes
    }

    static public func constantTimeAreEqual(a: String, b: String): Bool {
    let isEqual: Bool = a.size == b.size
    let len: Int64 = a.size
    if (isEqual)        {
            for (int i = 0; i != len; i++)
            {
                isEqual &= (a[i] == b[i]) {
        ;
            }
    }
    else        {
            for (int i = 0; i != len; i++)
            {
                isEqual &= (a[i] == ' ');
            }
        }
    return isEqual
    }

    static public func fromByteArray(bytes: Array<Int8>): String {
    return bytes |> asCharArray |> String
    }

    static public func asCharArray(bytes: Array<Int8>): Array<Rune> {
    let chars: Array<Rune> = Array<Rune>(bytes.size)
    var i = 0
    while (i != chars.size) {
        chars[i] = (char)(bytes[i] & 0xff)
        i++
    }
    return chars
    }

    static public func split(input: String, delimiter: Rune): Array<String> {
    let v: Vector = Vector()
    let moreTokens: Bool = true
    var subString: String
    while (moreTokens)        {
            int tokenLocation = input.indexOf(delimiter);
            if (tokenLocation >= 0)
            {
                subString = input.slice(0, tokenLocation);
                v.addElement(subString);
                input = input.slice(tokenLocation + 1);
            }
            else
            {
                moreTokens = false;
                v.addElement(input) {
        }
    }
    let res: Array<String> = Array<String>(v.size)
    var i = 0
    while (i != res.size) {
        res[i] = (String)v.elementAt(i)
        i++
    }
    return res
    }

    static public func newList(): StringList {
    return StringListImpl()
    }

    static public func lineSeparator(): String {
    return LINE_SEPARATOR
    }

    public func add(s: String): Bool {
    return list.append(s)
    }

    public func get(index: Int64): String {
    return (list[index] as String)
    }

    public func set(index: Int64, element: String): String {
    return (list[index] = element as String)
    }

    public func size(): Int64 {
    return list.size
    }

    public func iterator(): Iterator {
    return list.iterator()
    }

    public func toStringArray(): Array<String> {
    let strs: Array<String> = Array<String>(this.size)
    var i = 0
    while (i != strs.size) {
        strs[i] = this[i]
        i++
    }
    return strs
    }

}