// ElGamalParameter.cj — 自动翻译
// 源: org.bouncycastle.internal.asn1.oiw.ElGamalParameter
// 模块: bouncycastle::internal::asn1::oiw

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class ElGamalParameter {

    static public func getInstance(o: Any): ElGamalParameter {
    if (o instanceof ElGamalParameter)        {
            return (ElGamalParameter) {
        o
    }
    else if (o != null)        {
            return new ElGamalParameter(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getP(): BigInt {
    return p.getPositiveValue()
    }

    public func getG(): BigInt {
    return g.getPositiveValue()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(p, g)
    }

}