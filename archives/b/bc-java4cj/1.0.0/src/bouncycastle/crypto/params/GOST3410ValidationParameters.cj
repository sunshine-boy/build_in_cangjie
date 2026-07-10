// GOST3410ValidationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.GOST3410ValidationParameters
// 模块: bouncycastle::crypto::params

class GOST3410ValidationParameters {

    public func getC(): Int64 {
    return c
    }

    public func getX0(): Int64 {
    return x0
    }

    public func getCL(): Int64 {
    return cL
    }

    public func getX0L(): Int64 {
    return x0L
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof GOST3410ValidationParameters)) {
        return false
    }
    let other: GOST3410ValidationParameters = (o as GOST3410ValidationParameters)
    if (other.c != this.c) {
        return false
    }
    if (other.x0 != this.x0) {
        return false
    }
    if (other.cL != this.cL) {
        return false
    }
    if (other.x0L != this.x0L) {
        return false
    }
    return true
    }

    public func hashCode(): Int64 {
    return x0 ^ c ^ (int) x0L ^ (int)(x0L >> 32) ^ (int) cL ^ (int)(cL >> 32)
    }

}