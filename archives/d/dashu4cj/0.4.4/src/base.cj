// dashu4cj-base: 通用类型与工具函数

package dashu4cj

import std.collection.ArrayList
import std.convert.*

// ─── 符号枚举 ──────────────────────────────────────────
public enum Sign {
    | Positive | Negative | Zero

    public operator func ==(rhs: Sign): Bool {
        match (this) {
            case Positive => match (rhs) { case Positive => true; case _ => false }
            case Negative => match (rhs) { case Negative => true; case _ => false }
            case Zero => match (rhs) { case Zero => true; case _ => false }
        }
    }
    public operator func !=(rhs: Sign): Bool { return !(this == rhs) }

    public func negate(): Sign {
        match (this) { case Positive => Negative; case Negative => Positive; case Zero => Zero }
    }

    public func mul(other: Sign): Sign {
        match (this) { case Zero => Zero; case Positive => other; case Negative => other.negate() }
    }
}

// 内部数字转十进制字符串 (小端序, 每元素 0-9999)
public func digitsToStr(digits: ArrayList<Int64>, sgn: Sign): String {
    if (digits.size == 0) { return "0" }
    var result = StringBuilder()
    if (sgn == Sign.Negative) { result.append('-') }
    var i = digits.size - 1
    while (i >= 0) {
        let v = digits[i]
        let s = v.toString()
        if (i != digits.size - 1) {
            var j = 4 - s.size
            while (j > 0) { result.append('0'); j-- }
        }
        result.append(s)
        i--
    }
    return result.toString()
}

// 十进制字符串转 Int64 数组 (小端序, 每元素 0-9999)
public func strToDigits(s: String): ArrayList<Int64> {
    let result = ArrayList<Int64>()
    let runes = s.toRuneArray()
    let n = runes.size
    var i = n
    while (i > 0) {
        let start = if (i - 4 >= 0) { i - 4 } else { 0 }
        let chunk = String(runes[start..i])
        match (Int64.tryParse(chunk)) { case Some(v) => result.add(v); case None => result.add(0) }
        i = start
    }
    // 反转成小端序
    var rev = ArrayList<Int64>()
    var ri = result.size - 1
    while (ri >= 0) {
        rev.add(result[ri])
        ri--
    }
    return rev
}
