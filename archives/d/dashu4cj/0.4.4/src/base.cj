// dashu4cj-base: 通用 trait 定义与基础类型
// 上游对应: dashu-base (Rust)
// 移植说明: Rust trait → Cangjie interface; 提供大数运算共享类型

package dashu4cj

import std.collection.ArrayList

// ─── 符号枚举 ──────────────────────────────────────────
public enum Sign {
    | Positive   // 正数
    | Negative   // 负数
    | Zero       // 零 (符号中立)

    // 取反
    public func negate(): Sign {
        match (this) {
            case Positive => Negative
            case Negative => Positive
            case Zero => Zero
        }
    }

    // 乘另一个符号
    public func mul(other: Sign): Sign {
        match (this) {
            case Zero => Zero
            case Positive => other
            case Negative => other.negate()
        }
    }
}

// ─── 数学运算 trait ─────────────────────────────────────
public interface Addable<T> {
    public func add(rhs: T): T
}

public interface Subtractable<T> {
    public func sub(rhs: T): T
}

public interface Multipliable<T> {
    public func mul(rhs: T): T
}

public interface Divisible<T> {
    public func div(rhs: T): T
}

public interface Comparable<T> {
    public func compareTo(rhs: T): Int64  // -1: <, 0: ==, 1: >
}

// ─── 转换 trait ─────────────────────────────────────────
public interface ToString {
    public func toStr(): String
}

// ─── 内部工具函数 ──────────────────────────────────────
// 将 UInt64 数组转十进制字符串 (小端序, 每元素存 0-9999)
public func digitsToStr(digits: ArrayList<UInt64>, sign: Sign): String {
    if (digits.size == 0) { return "0" }
    var result = StringBuilder()
    if (sign == Negative) { result.append('-') }
    // 最高有效位不用前导零
    let last = digits.size - 1
    result.append(digits[last].toString())
    var i = last - 1
    while (i >= 0) {
        let s = digits[i].toString()
        var j = 4 - s.size
        while (j > 0) { result.append('0'); j-- }
        result.append(s)
        i--
    }
    return result.toString()
}

// 十进制字符串转 UInt64 数组 (小端序, 每元素 0-9999)
public func strToDigits(s: String): ArrayList<UInt64> {
    let result = ArrayList<UInt64>()
    let n = s.size
    var i = n
    while (i > 0) {
        let start = if (i - 4 >= 0) i - 4 else 0
        let chunk = s.substring(start, i)
        result.insert(0, UInt64.tryParse(chunk).getOrElse(0))
        i = start
    }
    // 去除前导零
    while (result.size > 1 && result[result.size - 1] == 0 as UInt64) {
        result.pop()
    }
    return result
}
