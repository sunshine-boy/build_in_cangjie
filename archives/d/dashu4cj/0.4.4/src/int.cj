// dashu4cj-int: 任意精度整数
// 上游对应: dashu-int (Rust)
// 内部表示: 10000 进制, digits[0] 最低位, 统一使用 Int64 避免类型转换

package dashu4cj

import std.collection.ArrayList
import std.convert.*

// ─── 无符号大整数 UBig ──────────────────────────────────
public class UBig {
    var digits: ArrayList<Int64>

    public static func zero(): UBig { return UBig(ArrayList<Int64>()) }

    public static func fromI64(v: Int64): UBig {
        let d = ArrayList<Int64>()
        if (v != 0) { d.add(v) }
        return UBig(d)
    }

    public static func fromStr(s: String): UBig {
        var str = s
        if (str.size > 0) {
            let runes = str.toRuneArray()
            if (runes.size > 0) {
                let b = runes[0] as Int64
                if (b == 45 || b == 43) {
                    str = String(runes[1..runes.size])
                }
            }
        }
        return UBig(strToDigits(str))
    }

    internal init(digits: ArrayList<Int64>) { this.digits = digits }

    internal func clone(): UBig {
        let d = ArrayList<Int64>()
        for (v in digits) { d.add(v) }
        return UBig(d)
    }

    // 安全索引
    internal func get(idx: Int64): Int64 {
        if (idx < digits.size) { return digits[idx] }
        return 0
    }

    internal static func getFrom(arr: ArrayList<Int64>, idx: Int64): Int64 {
        if (idx < arr.size) { return arr[idx] }
        return 0
    }

    // 去除前导零
    internal static func trim(arr: ArrayList<Int64>): ArrayList<Int64> {
        var end = arr.size - 1
        while (end > 0) {
            if (arr[end] != 0) { break }
            end--
        }
        var r = ArrayList<Int64>()
        var i: Int64 = 0
        while (i <= end) {
            r.add(arr[i])
            i++
        }
        return r
    }

    // ─── 比较 ────────────────────────────────────────
    public func compareTo(rhs: UBig): Int64 {
        if (digits.size != rhs.digits.size) {
            return if (digits.size > rhs.digits.size) { 1 } else { -1 }
        }
        var i = digits.size - 1
        while (i >= 0) {
            let a = get(i); let b = rhs.get(i)
            if (a != b) { return if (a > b) { 1 } else { -1 } }
            i--
        }
        return 0
    }

    public func equals(rhs: UBig): Bool { return compareTo(rhs) == 0 }

    // ─── 加法 ────────────────────────────────────────
    public func add(rhs: UBig): UBig {
        let r = ArrayList<Int64>()
        var carry: Int64 = 0
        let maxLen = if (digits.size > rhs.digits.size) { digits.size } else { rhs.digits.size }
        var i: Int64 = 0
        while (i < maxLen || carry > 0) {
            let sum = get(i) + rhs.get(i) + carry
            r.add(sum % 10000)
            carry = sum / 10000
            i++
        }
        return UBig(r)
    }

    // ─── 减法 ────────────────────────────────────────
    public func sub(rhs: UBig): UBig {
        let r = ArrayList<Int64>()
        var borrow: Int64 = 0
        var i: Int64 = 0
        while (i < digits.size) {
            var diff = get(i) - rhs.get(i) - borrow
            if (diff < 0) { diff += 10000; borrow = 1 } else { borrow = 0 }
            r.add(diff)
            i++
        }
        return UBig(UBig.trim(r))
    }

    // ─── 乘法 ────────────────────────────────────────
    public func mul(rhs: UBig): UBig {
        if (digits.size == 0 || rhs.digits.size == 0) { return UBig.zero() }
        let size = digits.size + rhs.digits.size
        var r = ArrayList<Int64>()
        var i: Int64 = 0
        while (i < size) { r.add(0); i++ }
        i = 0
        while (i < digits.size) {
            var carry: Int64 = 0
            var j: Int64 = 0
            while (j < rhs.digits.size || carry > 0) {
                let a = get(i)
                let b = rhs.get(j)
                let idx = i + j
                let cur = getFrom(r, idx) + a * b + carry
                // 重新构建列表更新值
                var updated = ArrayList<Int64>()
                var k: Int64 = 0
                while (k < r.size) { updated.add(if (k == idx) { cur % 10000 } else { getFrom(r, k) }); k++ }
                r = updated
                carry = cur / 10000
                j++
            }
            i++
        }
        return UBig(UBig.trim(r))
    }

    // ─── 除法 ────────────────────────────────────────
    public func divMod(rhs: UBig): (UBig, UBig) {
        if (rhs.digits.size == 0) { return (UBig.zero(), UBig.zero()) }
        if (compareTo(rhs) < 0) { return (UBig.zero(), clone()) }
        if (equals(rhs)) { return (UBig.fromI64(1), UBig.zero()) }
        let q = ArrayList<Int64>()
        var rem = ArrayList<Int64>()
        var i = digits.size - 1
        while (i >= 0) {
            rem.add(get(i))
            rem = UBig.trim(rem)
            let qd = estimateQ(rem, rhs.digits)
            q.add(qd)
            let qBig = UBig(ArrayList<Int64>([qd]))
            let sub = qBig.mul(rhs)
            let remBig = UBig(rem)
            if (remBig.compareTo(sub) >= 0) {
                rem = remBig.sub(sub).digits
            } else {
                let qAdj = qd - 1
                let qBigAdj = UBig(ArrayList<Int64>([qAdj]))
                rem = remBig.sub(qBigAdj.mul(rhs)).digits
            }
            i--
        }
        return (UBig(UBig.trim(q)), UBig(UBig.trim(rem)))
    }

    internal func estimateQ(rem: ArrayList<Int64>, div: ArrayList<Int64>): Int64 {
        if (rem.size == 0) { return 0 }
        let rLast = getFrom(rem, rem.size - 1)
        let dLast = if (div.size > 0) { getFrom(div, div.size - 1) } else { 1 }
        if (dLast == 0) { return 0 }
        return if (rem.size > div.size && rem.size >= 2) {
            let high = getFrom(rem, rem.size - 1) * 10000 + getFrom(rem, rem.size - 2)
            high / dLast
        } else { rLast / dLast }
    }

    // ─── 幂次 ────────────────────────────────────────
    public func pow(exp: Int64): UBig {
        if (exp == 0) { return UBig.fromI64(1) }
        var base = clone()
        var e = exp
        var result = UBig.fromI64(1)
        while (e > 0) {
            if (e % 2 == 1) { result = result.mul(base) }
            base = base.mul(base)
            e = e / 2
        }
        return result
    }

    public func toStr(): String { return digitsToStr(digits, Sign.Positive) }
    public func toI64(): Int64 { return if (digits.size == 0) { 0 } else { get(0) } }
}

// ─── 有符号大整数 IBig ──────────────────────────────────
public class IBig {
    var sign: Sign
    var magnitude: UBig

    public static func zero(): IBig { return IBig(Sign.Zero, UBig.zero()) }

    public static func fromI64(v: Int64): IBig {
        if (v == 0) { return IBig.zero() }
        let s = if (v > 0) { Sign.Positive } else { Sign.Negative }
        return IBig(s, UBig.fromI64(if (v > 0) { v } else { -v }))
    }

    public static func fromStr(s: String): IBig {
        if (s.size == 0) { return IBig.zero() }
        let b = s[0] as Int64
        var numStr = s
        var sig = Sign.Positive
        if (b == 45) { sig = Sign.Negative; let r = s.toRuneArray(); numStr = String(r[1..r.size]) }
        else if (b == 43) { let r = s.toRuneArray(); numStr = String(r[1..r.size]) }
        let mag = UBig.fromStr(numStr)
        if (mag.digits.size == 0) { return IBig.zero() }
        return IBig(sig, mag)
    }

    internal init(sign: Sign, magnitude: UBig) { this.sign = sign; this.magnitude = magnitude }

    public func negate(): IBig { return IBig(sign.negate(), magnitude) }
    public func abs(): IBig { return IBig(Sign.Positive, magnitude) }

    public func compareTo(rhs: IBig): Int64 {
        if (sign != rhs.sign) {
            if (sign == Sign.Zero && rhs.sign == Sign.Zero) { return 0 }
            if (sign == Sign.Zero) { return if (rhs.sign == Sign.Negative) { 1 } else { -1 } }
            if (sign == Sign.Positive) { return 1 }
            return -1
        }
        if (sign == Sign.Zero) { return 0 }
        let mc = magnitude.compareTo(rhs.magnitude)
        return if (sign == Sign.Positive) { mc } else { -mc }
    }

    public func equals(rhs: IBig): Bool { return sign == rhs.sign && magnitude.equals(rhs.magnitude) }

    public func add(rhs: IBig): IBig {
        if (sign == Sign.Zero) { return rhs }
        if (rhs.sign == Sign.Zero) { return IBig(sign, magnitude) }
        if (sign == rhs.sign) { return IBig(sign, magnitude.add(rhs.magnitude)) }
        let cmp = magnitude.compareTo(rhs.magnitude)
        if (cmp == 0) { return IBig.zero() }
        let rs = if (cmp > 0) { sign } else { rhs.sign }
        let rm = if (cmp > 0) { magnitude.sub(rhs.magnitude) } else { rhs.magnitude.sub(magnitude) }
        return IBig(rs, rm)
    }

    public func sub(rhs: IBig): IBig { return add(rhs.negate()) }
    public func mul(rhs: IBig): IBig {
        if (sign == Sign.Zero || rhs.sign == Sign.Zero) { return IBig.zero() }
        return IBig(sign.mul(rhs.sign), magnitude.mul(rhs.magnitude))
    }

    public func divMod(rhs: IBig): (IBig, IBig) {
        let (q, r) = magnitude.divMod(rhs.magnitude)
        let qs = if (sign == rhs.sign) { Sign.Positive } else { Sign.Negative }
        if (q.digits.size == 0) { return (IBig.zero(), IBig(Sign.Zero, r)) }
        return (IBig(qs, q), IBig(sign, r))
    }

    public func pow(exp: Int64): IBig {
        let rm = magnitude.pow(exp)
        let rs = if (exp % 2 == 0 || sign == Sign.Positive) { Sign.Positive } else { sign }
        return IBig(rs, rm)
    }

    public func toStr(): String {
        if (sign == Sign.Zero) { return "0" }
        return (if (sign == Sign.Negative) { "-" } else { "" }) + magnitude.toStr()
    }

    public func toI64(): Int64 {
        if (sign == Sign.Zero) { return 0 }
        let v = magnitude.toI64()
        return if (sign == Sign.Positive) { v } else { -v }
    }
}
