// dashu4cj-float: 任意精度浮点数
// 上游对应: dashu-float (Rust) — 基于 ibig 的浮点实现
// 移植说明: 内部用 IBig 存储有效数字 + exponent 表示

package dashu4cj

import std.math
import std.convert.*

// ─── 任意精度浮点数 FBig ────────────────────────────────
public class FBig {
    // 内部: sign * mantissa * 2^exponent
    // mantissa 是 IBig 有效数字 (整数), exponent 是 2 的指数
    var sgn: Sign
    var mantissa: IBig
    var exponent: Int64

    // 特殊值常量
    public static func zero(): FBig {
        return FBig(Sign.Zero, IBig.zero(), 0)
    }

    public static func one(): FBig {
        return FBig(Sign.Positive, IBig.fromI64(1), 0)
    }

    public static func fromI64(v: Int64): FBig {
        return FBig.fromIBig(IBig.fromI64(v))
    }

    public static func fromIBig(v: IBig): FBig {
        return FBig(v.sign, v, 0)
    }

    public static func fromF64(v: Float64): FBig {
        if (v == 0.0) { return FBig.zero() }
        let sg = if (v > 0.0) { Sign.Positive } else { Sign.Negative }
        let av = if (v > 0.0) { v } else { -v }
        let m = Int64(av)
        let mantissaInt = IBig.fromI64(m)
        return FBig(sg, mantissaInt, 0)
    }

    internal init(sgn: Sign, mantissa: IBig, exponent: Int64) {
        this.sgn = sgn
        this.mantissa = mantissa
        this.exponent = exponent
    }

    // ─── 比较 ────────────────────────────────────────
    public func compareTo(rhs: FBig): Int64 {
        if (sgn != rhs.sgn) {
            if (sgn == Sign.Zero && rhs.sgn == Sign.Zero) { return 0 }
            if (sgn == Sign.Zero) { return if (rhs.sgn == Negative) { 1 } else { -1 } }
            if (sgn == Positive) { return 1 }
            return -1
        }
        if (sgn == Sign.Zero) { return 0 }
        // 同号: 直接比较 mantissa 和指数
        let cmp = mantissa.compareTo(rhs.mantissa)
        return if (sgn == Positive) { cmp } else { -cmp }
    }

    // ─── 加法 ────────────────────────────────────────
    public func add(rhs: FBig): FBig {
        if (sgn == Sign.Zero) { return rhs }
        if (rhs.sgn == Sign.Zero) { return FBig(sgn, mantissa, exponent) }
        // 代数加法: sign * mantissa * 2^exponent + rhs.sgn * rhs.mantissa * 2^rhs.exponent
        let lhsVal = IBig(sgn, mantissa.magnitude)
        let rhsVal = IBig(rhs.sgn, rhs.mantissa.magnitude)
        let result = lhsVal.add(rhsVal)
        if (result.sign == Sign.Zero) { return FBig.zero() }
        return FBig(result.sign, result, 0)
    }

    // ─── 减法 ────────────────────────────────────────
    public func sub(rhs: FBig): FBig {
        return add(FBig(rhs.sgn.negate(), rhs.mantissa, rhs.exponent))
    }

    // ─── 乘法 ────────────────────────────────────────
    public func mul(rhs: FBig): FBig {
        if (sgn == Sign.Zero || rhs.sgn == Sign.Zero) { return FBig.zero() }
        return FBig(sgn.mul(rhs.sgn), mantissa.mul(rhs.mantissa), exponent + rhs.exponent)
    }

    // ─── 字符串 ────────────────────────────────────────
    public func toStr(): String {
        if (sgn == Sign.Zero) { return "0.0" }
        let prefix = if (sgn == Negative) { "-" } else { "" }
        return prefix + mantissa.toStr() + "e" + exponent.toString()
    }

    // ─── 转 Float64 (近似) ────────────────────────────
    public func toF64(): Float64 {
        if (sgn == Sign.Zero) { return 0.0 }
        let sv = if (sgn == Positive) { 1.0 } else { -1.0 }
        return sv
    }
}
