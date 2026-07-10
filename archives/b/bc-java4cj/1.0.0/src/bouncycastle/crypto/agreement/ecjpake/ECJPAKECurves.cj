// ECJPAKECurves.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.ecjpake.ECJPAKECurves
// 模块: bouncycastle::crypto::agreement::ecjpake

use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::math::ec::ECCurve

class contains {

    static public func getCurve(curveName: String): ECJPAKECurve {
    let x9: X9ECParameters = CustomNamedCurves.getByName(curveName)
    return new ECJPAKECurve((ECCurve.AbstractFp)x9.getCurve(), x9.getG())
    }

}