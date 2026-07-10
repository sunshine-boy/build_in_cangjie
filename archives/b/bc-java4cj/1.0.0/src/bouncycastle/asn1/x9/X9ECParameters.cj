// X9ECParameters.cj — 自动翻译
// 源: org.bouncycastle.asn1.x9.X9ECParameters
// 模块: bouncycastle::asn1::x9

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::field::FiniteField
use bouncycastle::math::field::PolynomialExtensionField
use std::math

class X9ECParameters {

    static public func getInstance(obj: Any): X9ECParameters {
    if (obj instanceof X9ECParameters)        {
            return (X9ECParameters) {
        obj
    }
    if (obj != null)        {
            return new X9ECParameters(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getCurve(): ECCurve {
    return curve.getCurve()
    }

    public func getG(): ECPoint {
    return g.getPoint()
    }

    public func getN(): BigInt {
    return n
    }

    public func getH(): BigInt {
    return h
    }

    public func getSeed(): Array<Int8> {
    return curve.getSeed()
    }

    public func hasSeed(): Bool {
    return curve.hasSeed()
    }

    public func getCurveEntry(): X9Curve {
    return curve
    }

    public func getFieldIDEntry(): X9FieldID {
    return fieldID
    }

    public func getBaseEntry(): X9ECPoint {
    return g
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(6)
    v.append(new ASN1Integer(ONE))
    v.append(fieldID)
    v.append(curve)
    v.append(g)
    v.append(new ASN1Integer(n))
    if (h != null)        {
            v.append(new ASN1Integer(h)) {
    }
    return DERSequence(v)
    }

}