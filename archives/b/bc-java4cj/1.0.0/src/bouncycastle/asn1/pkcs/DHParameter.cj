// DHParameter.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.DHParameter
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class DHParameter {

    static public func getInstance(obj: Any): DHParameter {
    if (obj instanceof DHParameter)        {
            return (DHParameter) {
        obj
    }
    if (obj != null)        {
            return new DHParameter(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getP(): BigInt {
    return p.getPositiveValue()
    }

    public func getG(): BigInt {
    return g.getPositiveValue()
    }

    public func getL(): BigInt {
    if (l == null) {
        return null
    }
    return l.getPositiveValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(p)
    v.append(g)
    if (this.getL() != null)        {
            v.add(l) {
    }
    return DERSequence(v)
    }

}