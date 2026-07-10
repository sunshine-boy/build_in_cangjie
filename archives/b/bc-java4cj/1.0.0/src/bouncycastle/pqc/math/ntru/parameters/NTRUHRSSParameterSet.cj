// NTRUHRSSParameterSet.cj — 自动翻译
// 源: org.bouncycastle.pqc.math.ntru.parameters.NTRUHRSSParameterSet
// 模块: bouncycastle::pqc::math::ntru::parameters

use bouncycastle::pqc::math::ntru::HRSS1373Polynomial
use bouncycastle::pqc::math::ntru::HRSSPolynomial
use bouncycastle::pqc::math::ntru::Polynomial

class for {

    public func createPolynomial(): Polynomial {
    return (if(this.n() == 1373) { HRSS1373Polynomial(this) } else { HRSSPolynomial(this) })
    }

    public func sampleFgBytes(): Int64 {
    return 2 * sampleIidBytes()
    }

    public func sampleRmBytes(): Int64 {
    return 2 * sampleIidBytes()
    }

}