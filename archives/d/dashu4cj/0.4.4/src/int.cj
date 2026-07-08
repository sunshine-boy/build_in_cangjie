// dashu4cj-int: 任意精度整数
// 上游对应: dashu-int (Rust) — 基于 ibig crate
// 移植说明: Rust 栈内联小整数 + 堆大整数 → Cangjie class + ArrayList<UInt64>
// 内部表示: 10000 进制 (每 UInt64 存 0-9999), 小端序

package dashu4cj

import std.collection.ArrayList

// ─── 无符号大整数 UBig ──────────────────────────────────
public class UBig {
    // 内部: 10000 进制小端序, digits[0] 是最低位
    var digits: ArrayList<UInt64>

    // 零
    public static func zero(): UBig {
        return UBig(ArrayList<UInt64>())
    }

    // 从 u64 构造
    public static func fromU64(v: UInt64): UBig {
        let d = ArrayList<UInt64>()
        if (v != UInt64(0)) { d.add(v) }
        return UBig(d)
    }

    // 从十进制字符串构造
    public static func fromStr(s: String): UBig {
        // 移除前导正负号
        var str = s
        if (str.size > 0) {
            let first = str[0] as Int64
            if (first == 45 || first == 43) {  // '-' = 45, '+' = 43
                let runes = str.toRuneArray()
                str = String(runes[1..runes.size])
            }
        }
        return UBig(strToDigits(str))
    }

    internal init(digits: ArrayList<UInt64>) {
        this.digits = digits
    }

    // 复制
    internal func clone(): UBig {
        let d = ArrayList<UInt64>()
        for (v in digits) { d.add(v) }
        return UBig(d)
    }

    // ─── 比较 ────────────────────────────────────────
    public func compareTo(rhs: UBig): Int64 {
        if (digits.size != rhs.digits.size) {
            return if (digits.size > rhs.digits.size) { 1 } else { -1 }
        }
        var i = digits.size - 1
        while (i >= 0) {
            if (digits[i] != rhs.digits[i]) {
                return if (digits[i] > rhs.digits[i]) { 1 } else { -1 }
            }
            i--
        }
        return 0
    }

    public func equals(rhs: UBig): Bool {
        return compareTo(rhs) == 0
    }

    // ─── 加法 ────────────────────────────────────────
    public func add(rhs: UBig): UBig {
        let result = ArrayList<UInt64>()
        var carry: UInt64 = 0
        let maxLen = if (digits.size > rhs.digits.size) { digits.size } else { rhs.digits.size }
        var i: Int64 = 0
        while (i < maxLen || carry > 0) {
            let a = if (i < digits.size) { digits[i] } else { UInt64(0) }
            let b = if (i < rhs.digits.size) { rhs.digits[i] } else { UInt64(0) }
            let sum = a + b + carry
            result.add(sum % 10000)
            carry = sum / 10000
            i++
        }
        return UBig(result)
    }

    // ─── 减法 (假设 self >= rhs) ─────────────────────
    public func sub(rhs: UBig): UBig {
        let result = ArrayList<UInt64>()
        var borrow: Int64 = 0
        var i: Int64 = 0
        while (i < digits.size) {
            let a = digits[i] as Int64
            let bOpt = if (i < rhs.digits.size) { rhs.digits[i] } else { Option<UInt64>.None }
            let b = match (bOpt) { case Some(v) => v as Int64; case None => 0 }
            var diff = a - b - borrow
            if (diff < 0) {
                diff += 10000
                borrow = 1
            } else {
                borrow = 0
            }
            result.add(diff as UInt64)
            i++
        }
        // 去除前导零 (重新构建列表)
        var trimmed = ArrayList<UInt64>()
        var idx = result.size - 1
        while (idx >= 0) {
            trimmed.add(result[idx])
            idx--
        }
        while (trimmed.size > 1 && trimmed[trimmed.size - 1] == UInt64(0) as UInt64) {
            trimmed = trimmed[0..trimmed.size - 1]
        }
        return UBig(trimmed)
    }

    // ─── 乘法 ────────────────────────────────────────
    public func mul(rhs: UBig): UBig {
        if (digits.size == 0 || rhs.digits.size == 0) {
            return UBig.zero()
        }
        let result = ArrayList<UInt64>()
        var i: Int64 = 0
        while (i < digits.size + rhs.digits.size) {
            result.add(UInt64(0))
            i++
        }
        i = 0
        while (i < digits.size) {
            var carry: UInt64 = 0
            var j: Int64 = 0
            while (j < rhs.digits.size || carry > 0) {
                let a = digits[i]
                let b = if (j < rhs.digits.size) { rhs.digits[j] } else { UInt64(0) }
                let idx = i + j
                let cur = result[idx] + a * b + carry
                result[idx] = cur % 10000
                carry = cur / 10000
                j++
            }
            i++
        }
        // 去除前导零
        while (result.size > 1 && result[result.size - 1] == UInt64(0)) {
            result = UBig(ArrayList<UInt64>())
        }
        return UBig(result)
    }

    // ─── 除法 (返回 (商, 余数)) ──────────────────────
    public func divMod(rhs: UBig): (UBig, UBig) {
        if (rhs.digits.size == 0) { return (UBig.zero(), UBig.zero()) }  // 除零返回零
        if (compareTo(rhs) < 0) { return (UBig.zero(), clone()) }
        if (equals(rhs)) { return (UBig.fromU64(1), UBig.zero()) }

        // 长除法
        let quotient = ArrayList<UInt64>()
        var remainder = ArrayList<UInt64>()
        var i = digits.size - 1
        while (i >= 0) {
            remainder.insert(0, digits[i])
            // 去除前导零
            while (remainder.size > 1 && remainder[remainder.size - 1] == UInt64(0)) {
                remainder = UBig(ArrayList<UInt64>())
            }
            let qDigit = estimateQuotient(remainder, rhs.digits)
            let qBig = UBig(ArrayList<UInt64>([qDigit]))
            let sub = qBig.mul(rhs)
            let remBig = UBig(remainder)
            if (remBig.compareTo(sub) >= 0) {
                remainder = remBig.sub(sub).digits
            } else {
                // 退位
                let qAdj = qDigit - 1
                let qBigAdj = UBig(ArrayList<UInt64>([qAdj]))
                remainder = remBig.sub(qBigAdj.mul(rhs)).digits
            }
            quotient.insert(0, qDigit)
            i--
        }
        // 去除商的前导零
        while (quotient.size > 1 && quotient[quotient.size - 1] == UInt64(0)) {
            quotient = UBig(ArrayList<UInt64>())
        }
        // 去除余数前导零
        while (remainder.size > 1 && remainder[remainder.size - 1] == UInt64(0)) {
            remainder = UBig(ArrayList<UInt64>())
        }
        return (UBig(quotient), UBig(remainder))
    }

    // 估计商的一位数字 (试商)
    internal func estimateQuotient(remainder: ArrayList<UInt64>, divisor: ArrayList<UInt64>): UInt64 {
        if (remainder.size == 0) { return 0 }
        let remLast = remainder[remainder.size - 1]
        let divLast = divisor[divisor.size - 1]
        if (divLast == UInt64(0)) { return 0 }
        if (remainder.size > divisor.size) {
            // 被除数比除数多一位
            if (remainder.size >= 2) {
                let high = remainder[remainder.size - 1] * 10000 + remainder[remainder.size - 2]
                return high / divLast
            }
            return remainder[remainder.size - 1] / divLast
        }
        return remLast / divLast
    }

    // ─── 幂次 ────────────────────────────────────────
    public func pow(exp: UInt64): UBig {
        if (exp == UInt64(0)) { return UBig.fromU64(1) }
        var base = clone()
        var e = exp
        var result = UBig.fromU64(1)
        while (e > 0) {
            if (e % 2 == 1 as UInt64) {
                result = result.mul(base)
            }
            base = base.mul(base)
            e = e / 2
        }
        return result
    }

    // ─── 字符串 ────────────────────────────────────────
    public func toStr(): String {
        return base.digitsToStr(digits, Sign.Positive)
    }

    // ─── 十进制值 ─────────────────────────────────────
    public func toU64(): UInt64 {
        if (digits.size == 0) { return 0 }
        return digits[0]
    }
}

// ─── 有符号大整数 IBig ──────────────────────────────────
public class IBig {
    var sign: Sign
    var magnitude: UBig  // 绝对值

    public static func zero(): IBig {
        return IBig(Sign.Zero, UBig.zero())
    }

    public static func fromI64(v: Int64): IBig {
        if (v == UInt64(0)) { return IBig.zero() }
        let s = if (v > 0) { Sign.Positive } else { Sign.Negative }
        let absV = if (v > 0) { v } else { -v }
        return IBig(s, UBig.fromU64(absV as UInt64))
    }

    public static func fromStr(s: String): IBig {
        if (s.size == 0) { return IBig.zero() }
        let first = s[0]
        var numStr = s
        var sig = Sign.Positive
        if (first == '-') { sig = Sign.Negative; numStr = s.substring(1, s.size) }
        else if (first == '+') { numStr = s.substring(1, s.size) }
        let mag = UBig.fromStr(numStr)
        if (mag.digits.size == 0) { return IBig.zero() }
        return IBig(sig, mag)
    }

    internal init(sign: Sign, magnitude: UBig) {
        this.sign = sign
        this.magnitude = magnitude
    }

    public func negate(): IBig {
        return IBig(sign.negate(), magnitude)
    }

    public func abs(): IBig {
        return IBig(Sign.Positive, magnitude)
    }

    // ─── 比较 ────────────────────────────────────────
    public func compareTo(rhs: IBig): Int64 {
        if (sign != rhs.sign) {
            if (sign == Sign.Zero && rhs.sign == Sign.Zero) { return 0 }
            if (sign == Sign.Zero) { return if (rhs.sign == Negative) { 1 } else { -1 } }
            if (sign == Positive) { return 1 }
            return -1  // 负 vs 正
        }
        if (sign == Sign.Zero) { return 0 }
        let magCmp = magnitude.compareTo(rhs.magnitude)
        return if (sign == Positive) { magCmp } else { -magCmp }
    }

    public func equals(rhs: IBig): Bool {
        return sign == rhs.sign && magnitude.equals(rhs.magnitude)
    }

    // ─── 加法 ────────────────────────────────────────
    public func add(rhs: IBig): IBig {
        if (sign == Sign.Zero) { return rhs }
        if (rhs.sign == Sign.Zero) { return IBig(sign, magnitude) }
        if (sign == rhs.sign) {
            return IBig(sign, magnitude.add(rhs.magnitude))
        }
        // 异号: 绝对值相减
        let cmp = magnitude.compareTo(rhs.magnitude)
        if (cmp == UInt64(0)) { return IBig.zero() }
        let resultSign = if (cmp > 0) { sign } else { rhs.sign }
        let resultMag = if (cmp > 0) { magnitude.sub(rhs.magnitude) } else { rhs.magnitude.sub(magnitude) }
        return IBig(resultSign, resultMag)
    }

    // ─── 减法 ────────────────────────────────────────
    public func sub(rhs: IBig): IBig {
        return add(rhs.negate())
    }

    // ─── 乘法 ────────────────────────────────────────
    public func mul(rhs: IBig): IBig {
        if (sign == Sign.Zero || rhs.sign == Sign.Zero) { return IBig.zero() }
        return IBig(sign.mul(rhs.sign), magnitude.mul(rhs.magnitude))
    }

    // ─── 除法 (返回 (商, 余数)) ──────────────────────
    public func divMod(rhs: IBig): (IBig, IBig) {
        let (q, r) = magnitude.divMod(rhs.magnitude)
        let qSign = if (sign == rhs.sign) { Sign.Positive } else { Sign.Negative }
        let rSign = sign
        if (q.digits.size == 0) { return (IBig.zero(), IBig(Sign.Zero, r)) }
        return (IBig(qSign, q), IBig(rSign, r))
    }

    // ─── 幂次 ────────────────────────────────────────
    public func pow(exp: UInt64): IBig {
        let resultMag = magnitude.pow(exp)
        let resultSign = if (exp % 2 == UInt64(0) || sign == Positive) { Sign.Positive } else { sign }
        return IBig(resultSign, resultMag)
    }

    // ─── 字符串 ────────────────────────────────────────
    public func toStr(): String {
        if (sign == Sign.Zero) { return "0" }
        let prefix = if (sign == Negative) { "-" } else { "" }
        return prefix + magnitude.toStr()
    }

    // ─── 数值 ─────────────────────────────────────────
    public func toI64(): Int64 {
        if (sign == Sign.Zero) { return 0 }
        let v = magnitude.toU64() as Int64
        return if (sign == Positive) { v } else { -v }
    }
}
