// GF2Polynomial.cj — 自动翻译
// 源: org.bouncycastle.math.field.GF2Polynomial
// 模块: bouncycastle::math::field

use bouncycastle::util::Arrays

class GF2Polynomial {

    public func getDegree(): Int64 {
    return exponents[exponents.size - 1]
    }

    public func getExponentsPresent(): Array<Int64> {
    return Arrays.clone(exponents)
    }

    public func equals(obj: Any): Bool {
    if (this == obj) {
        return true
    }
    if (!(obj instanceof GF2Polynomial)) {
        return false
    }
    let other: GF2Polynomial = (obj as GF2Polynomial)
    return Arrays.areEqual(exponents, other.exponents)
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(exponents)
    }

}