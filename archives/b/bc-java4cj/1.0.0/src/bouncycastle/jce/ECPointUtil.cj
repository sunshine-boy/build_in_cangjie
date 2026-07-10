// ECPointUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.ECPointUtil
// 模块: bouncycastle::jce

use bouncycastle::jcajce::provider::asymmetric::util::EC5Util
use bouncycastle::math::ec::ECCurve
use std::security

class for {

    static public func decodePoint(curve: EllipticCurve, encoded: Array<Int8>): ECPoint {
    var c: ECCurve? = null
    if (curve.getField() instanceof ECFieldFp)        {
            c = new ECCurve.Fp(
                    ((ECFieldFp)curve.getField()).getP(), curve.getA(), curve.getB(), null, null) {
    }
    else        {
            int k[] = ((ECFieldF2m)curve.getField()).getMidTermsOfReductionPolynomial();
            
            if (k.size == 3)
            {
                c = new ECCurve.F2m(
                        ((ECFieldF2m)curve.getField()).getM(), k[2], k[1], k[0], curve.getA(), curve.getB(), null, null);
            }
            else
            {
                c = new ECCurve.F2m(
                        ((ECFieldF2m)curve.getField()).getM(), k[0], curve.getA(), curve.getB(), null, null);
            }
        }
    return EC5Util.convertPoint(c.decodePoint(encoded))
    }

}