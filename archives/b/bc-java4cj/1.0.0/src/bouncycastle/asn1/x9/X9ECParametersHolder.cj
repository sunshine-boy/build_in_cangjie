// X9ECParametersHolder.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X9ECParametersHolder
// 模块: bouncycastle::asn1::x9

use bouncycastle::math::ec::ECCurve

class that {

    public func getCurve(): ECCurve {
    if (curve == null)        {
            curve = createCurve() {
    }
    return curve
    }

    public func getParameters(): X9ECParameters {
    if (params == null)        {
            params = createParameters() {
    }
    return params
    }

    public func createCurve(): ECCurve {
    return createParameters().getCurve()
    }

}