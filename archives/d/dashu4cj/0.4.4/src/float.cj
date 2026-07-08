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
    var sign: Sign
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
        return FBig(v.sign, v.abs(), 0)
    }

    public static func fromF64(v: Float64): FBig {
        if (v == 0.0) { return FBig.zero() }
        let sign = if (v > 0.0) Sign.Positive else Sign.Negative
        let absV = if (v > 0.0) v else -v
        let exp: Int64 = 0
        let mantissaInt = IBig.fromI64(absV as Int64)
        return FBig(sign, mantissaInt, exp)
    }

    internal init(sign: Sign, mantissa: IBig, exponent: Int64) {
        this.sign = sign
        this.mantissa = mantissa
        this.exponent = exponent
    }

    // ─── 比较 ────────────────────────────────────────
    public func compareTo(rhs: FBig): Int64 {
        if (sign != rhs.sign) {
            if (sign == Sign.Zero && rhs.sign == Sign.Zero) { return 0 }
            if (sign == Sign.Zero) { return if (rhs.sign == Negative) 1 else -1 }
            if (sign == Positive) { return 1 }
            return -1
        }
        if (sign == Sign.Zero) { return 0 }
        // 同号: 先归一化到同指数再比较 mantissa
        let expDiff = exponent - rhs.exponent
        let lhsNorm = if (expDiff >= 0) mantissa.mul(IBig.fromI64(1).mul(IBig.fromI64(2).pow(expDiff as UInt64))) else mantissa
        let rhsNorm = if (expDiff < 0) rhs.mantissa.mul(IBig.fromI64(1).mul(IBig.fromI64(2).pow((-expDiff) as UInt64))) else rhs.mantissa
        let cmp = if (expDiff >= 0) lhsNorm.compareTo(rhs.mantissa) else mantissa.compareTo(rhsNorm)
        return if (sign == Positive) cmp else -cmp
    }

    // ─── 加法 ────────────────────────────────────────
    public func add(rhs: FBig): FBig {
        if (sign == Sign.Zero) { return rhs }
        if (rhs.sign == Sign.Zero) { return FBig(sign, mantissa, exponent) }
        // 对齐指数
        var lhsMant = mantissa
        var rhsMant = rhs.mantissa
        var resultExp = exponent
        if (exponent < rhs.exponent) {
            let shift = rhs.exponent - exponent
            lhsMant = lhsMant.mul(IBig.fromI64(2).pow(shift as UInt64))
            resultExp = rhs.exponent
        } else if (exponent > rhs.exponent) {
            let shift = exponent - rhs.exponent
            rhsMant = rhsMant.mul(IBig.fromI64(2).pow(shift as UInt64))
        }
        // 加法
        let lhsIBig = IBig(sign, lhsMant)
        let rhsIBig = IBig(rhs.sign, rhsMant)
        let result = lhsIBig.add(rhsIBig)
        if (result.sign == Sign.Zero) { return FBig.zero() }
        return FBig(result.sign, result.magnitude, resultExp)
    }

    // ─── 减法 ────────────────────────────────────────
    public func sub(rhs: FBig): FBig {
        return add(FBig(rhs.sign.negate(), rhs.mantissa, rhs.exponent))
    }

    // ─── 乘法 ────────────────────────────────────────
    public func mul(rhs: FBig): FBig {
        if (sign == Sign.Zero || rhs.sign == Sign.Zero) { return FBig.zero() }
        return FBig(sign.mul(rhs.sign), mantissa.mul(rhs.mantissa), exponent + rhs.exponent)
    }

    // ─── 字符串 ────────────────────────────────────────
    public func toStr(): String {
        if (sign == Sign.Zero) { return "0.0" }
        let prefix = if (sign == Negative) "-" else ""
        return prefix + mantissa.toStr() + "e" + exponent.toString()
    }

    // ─── 转 Float64 (近似) ────────────────────────────
    public func toF64(): Float64 {
        if (sign == Sign.Zero) { return 0.0 }
        let m = mantissa.toI64() as Float64
        let e = exponent as Float64
        let result = m * math.pow(2.0, e)
        return if (sign == Positive) result else -result
    }
}
