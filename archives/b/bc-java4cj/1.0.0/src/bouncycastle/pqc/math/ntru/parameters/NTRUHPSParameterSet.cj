// NTRUHPSParameterSet.cj — 自动翻译
// 源: org.bouncycastle.pqc.math.ntru.parameters.NTRUHPSParameterSet
// 模块: bouncycastle::pqc::math::ntru::parameters

use bouncycastle::pqc::math::ntru::HPSPolynomial
use bouncycastle::pqc::math::ntru::Polynomial

class for {

    public func createPolynomial(): Polynomial {
    return HPSPolynomial(this)
    }

    public func sampleFgBytes(): Int64 {
    return sampleIidBytes() + sampleFixedTypeBytes()
    }

    public func sampleRmBytes(): Int64 {
    return sampleIidBytes() + sampleFixedTypeBytes()
    }

    public func weight(): Int64 {
    return q() / 8 - 2
    }

}