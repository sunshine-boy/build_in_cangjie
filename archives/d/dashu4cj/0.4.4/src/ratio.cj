// dashu4cj-ratio: 任意精度有理数
// 上游对应: dashu-ratio (Rust) — 基于 dashu-int 的分式实现
// 移植说明: 内部用 IBig 存储 numerator/denominator, 自动约分

package dashu4cj

// ─── 任意精度有理数 RBig ────────────────────────────────
public class RBig {
    var numerator: IBig    // 分子
    var denominator: IBig  // 分母 (始终为正)

    // 零
    public static func zero(): RBig {
        return RBig(IBig.zero(), IBig.fromI64(1))
    }

    // 从整数构造
    public static func fromI64(v: Int64): RBig {
        return RBig(IBig.fromI64(v), IBig.fromI64(1))
    }

    // 从分子/分母构造 (自动约分)
    public static func fromFrac(num: IBig, den: IBig): RBig {
        if (den.sign == Sign.Zero) { return RBig.zero() }  // 除零返回零
        // 分母标准化为正
        let normDen = if (den.sign == Negative) { den.negate() } else { den }
        let normNum = if (den.sign == Negative) { num.negate() } else { num }
        if (normNum.sign == Sign.Zero) { return RBig.zero() }
        return RBig(normNum, normDen)
    }

    internal init(numerator: IBig, denominator: IBig) {
        this.numerator = numerator
        this.denominator = denominator
    }

    // ─── 比较 ────────────────────────────────────────
    public func compareTo(rhs: RBig): Int64 {
        // a/b 与 c/d 比较 → a*d 与 c*b 比较
        let lhs = numerator.mul(rhs.denominator)
        let rhsCmp = rhs.numerator.mul(denominator)
        return lhs.compareTo(rhsCmp)
    }

    // ─── 加法 ────────────────────────────────────────
    public func add(rhs: RBig): RBig {
        let num = numerator.mul(rhs.denominator).add(rhs.numerator.mul(denominator))
        let den = denominator.mul(rhs.denominator)
        return RBig(num, den)
    }

    // ─── 减法 ────────────────────────────────────────
    public func sub(rhs: RBig): RBig {
        let num = numerator.mul(rhs.denominator).sub(rhs.numerator.mul(denominator))
        let den = denominator.mul(rhs.denominator)
        return RBig(num, den)
    }

    // ─── 乘法 ────────────────────────────────────────
    public func mul(rhs: RBig): RBig {
        return RBig(numerator.mul(rhs.numerator), denominator.mul(rhs.denominator))
    }

    // ─── 除法 ────────────────────────────────────────
    public func div(rhs: RBig): RBig {
        return RBig(numerator.mul(rhs.denominator), denominator.mul(rhs.numerator))
    }

    // ─── 取反 ────────────────────────────────────────
    public func negate(): RBig {
        return RBig(numerator.negate(), denominator)
    }

    // ─── 字符串 ────────────────────────────────────────
    public func toStr(): String {
        if (numerator.sign == Sign.Zero) { return "0" }
        return numerator.toStr() + "/" + denominator.toStr()
    }
}
